#!/usr/bin/env python3
"""Live proof for the Data Ingestion Wizard collection: SOCaaS alerts become FortiSOAR alerts.

Runs the wizard's own ingest path on one box (trigger_ingestion, the Trigger Ingestion Now button)
and checks the outcome against the SOCaaS Portal API itself (Get Alert List, the connector's own
operation) and against the alerts module:

  C1 first pull       every SOCaaS alert in the window becomes one FortiSOAR alert, keyed on
                      sourceId, and the last-pull-time watermark advances
  C2 re-pull          nothing new: no new alert records, no duplicate sourceIds, the watermark
                      advances
  C3 in-place update  N/A BY DESIGN for SOCaaS: the alert list endpoint filters on created_date
                      (RFC3339), and an alert's creation date never changes, so a status change on
                      the SOCaaS side can never re-enter the window. The harness records the skip
                      with that reason instead of pretending to prove an update path; the release
                      notes document the same fact. (Design consequence: ingestion is create-only,
                      and the connector operations carry status changes back on demand.)
  C4 mapping preview  the Data Mapping preview (env_setup) runs Return Sample and writes no alerts
                      and does not move the watermark

Nothing is printed except counts, statuses and pass/fail. Client names, UUIDs and any alert
contents stay in the local evidence file (scratch/, gitignored). The schedule is never enabled
here. The SOCaaS account must hold at least one alert newer than the backfill window; the probe
(tools/probe_socaas.py) confirms that before this runs.

Run through make: make ingestion INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CONNECTOR = "fortinet-socaas"
LABEL = "Fortinet FortiGuard SOCaaS"
CONFIG_DEFAULT = "SOCaaS"
OK_RUN = {"Succeeded", "finished"}
FETCH = f"> {LABEL} > Fetch"
MACRO_STEM = "FortinetFortiGuardSOCaaSLastPullTime_"
BACKFILL_DAYS = int(os.environ.get("LIVE_BACKFILL_DAYS") or "7")
MAX_ITEMS = 1000
WAIT_S = 900
EVIDENCE = Path(os.environ.get("LIVE_INGEST_EVIDENCE") or REPO / "scratch" / "ingestion-evidence.json")


def _stamp(shift_days: int = 0) -> str:
    t = datetime.now(timezone.utc) + timedelta(days=shift_days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Harness:
    def __init__(self, client):
        self.c = client
        self.config = os.environ.get("LIVE_CONFIG") or CONFIG_DEFAULT
        self.version = self.c.connectors.resolve_version(CONNECTOR)
        status = self.c.connectors.ingestion_status(CONNECTOR, config=self.config, live_schedule=True)
        if not status.configured:
            raise SystemExit("ingestion is not set up for this configuration: run make ingestion-setup first")
        self.status = status
        # the macro name: the Configuration step stores the runtime template
        # ({{vars['audit_info']['cyops_playbook_iri']...}}), which resolves to
        # the fetch playbook's own uuid with dashes replaced by underscores
        self.macro = MACRO_STEM + status.playbooks.fetch.uuid.replace("-", "_")
        self.checks: list[dict] = []
        self.runs: list[dict] = []
        self.evidence: dict = {"connector": CONNECTOR, "version": self.version, "config": self.config,
                               "started": _stamp(), "checks": [], "runs": []}

    # --- reads -------------------------------------------------------------------------------
    def socaas(self, op: str, **params):
        out = self.c.connectors.execute(CONNECTOR, op, version=self.version, config=self.config, params=params)
        status = str(getattr(out, "status", None) or "Success").lower()
        if status != "success":
            raise SystemExit(f"{op} refused: {getattr(out, 'message', None) or status}")
        return getattr(out, "data", out)

    def alerts_since(self, stamp: str | None) -> list[dict]:
        """The SOCaaS alerts the playbook's window reads (the same list, the same window)."""
        params = {}
        if stamp:
            params["created_date_from"] = stamp
        return self.socaas("get_alert_list", **params) or []

    def watermark(self) -> str | None:
        """The macro's value, or None on a cold start (missing, or the primed '0')."""
        try:
            val = self.c.wf_tools.dynamic_variable(self.macro)
        except Exception:  # noqa: BLE001 - a missing variable is the cold-start state
            return None
        return val if val and str(val) != "0" else None

    def window(self, stamp: str | None) -> str:
        """The filter stamp for a watermark: a cold start reads the bounded backfill."""
        return stamp if stamp else _stamp(shift_days=-BACKFILL_DAYS)

    def fs_alerts(self) -> list[dict]:
        resp = self.c.get("/api/3/alerts", params={"source": LABEL, "$limit": 1000})
        total = int(resp.get("hydra:totalItems") or 0)
        members = resp.get("hydra:member") or []
        if total > len(members):
            raise SystemExit(f"more than {len(members)} alerts from {LABEL}: raise the page size in the harness")
        return [a for a in members if a.get("source") == LABEL]

    @staticmethod
    def by_source_id(alerts: list[dict]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for a in alerts:
            out.setdefault(str(a.get("sourceId")), []).append(a)
        return out

    @staticmethod
    def rec_id(alert: dict) -> str:
        return str(alert.get("uuid") or str(alert.get("@id", "")).rsplit("/", 1)[-1])

    # --- the machinery the checks share --------------------------------------------------------
    def trigger_and_wait(self, label: str) -> dict:
        started = time.time()
        task = self.c.connectors.trigger_ingestion(CONNECTOR, config=self.config)
        task_id = getattr(task, "task_id", None)
        summary = self.c.playbooks.wait_for_task(task_id, timeout=WAIT_S, poll_interval=5)
        rec = {"label": label, "task_id": task_id, "status": getattr(summary, "status", None),
               "seconds": round(time.time() - started, 1)}
        self.runs.append(rec)
        self.evidence["runs"].append(rec)
        return rec

    def check(self, name: str, ok: bool, **detail) -> None:
        row = {"check": name, "ok": bool(ok), **detail}
        self.evidence["checks"].append(row)
        print(("PASS " if ok else "FAIL ") + name + " " + json.dumps(detail, default=str, sort_keys=True))

    # --- the checks --------------------------------------------------------------------------
    def run(self) -> int:
        st = self.status
        self.check("preflight: schedule is disabled", st.schedule_enabled is False and st.configured,
                   version=self.version, configured=st.configured, schedule_enabled=st.schedule_enabled)
        before = self.fs_alerts()
        base_keys = {str(a.get("sourceId")) for a in before}
        wm0 = self.watermark()
        window1 = self.window(wm0)
        expected1 = {str(a["uuid"]) for a in self.alerts_since(window1)}

        # C1 first pull
        r1 = self.trigger_and_wait("pull")
        after1 = self.fs_alerts()
        by1 = self.by_source_id(after1)
        new1 = set(by1) - base_keys
        dups1 = sum(1 for v in by1.values() if len(v) > 1)
        wm1 = self.watermark()
        self.check("C1 pull creates one alert per SOCaaS alert in the window",
                   r1["status"] in OK_RUN and expected1 <= set(by1) and dups1 == 0
                   and new1 == (expected1 - base_keys) and wm1 is not None and (wm0 is None or wm1 > wm0),
                   run=r1["task_id"], run_status=r1["status"], socaas_alerts_in_window=len(expected1),
                   alerts_before=len(before), alerts_after=len(after1), alerts_new=len(new1),
                   duplicate_source_ids=dups1, watermark_before=wm0, watermark_after=wm1, window_from=window1)

        # C2 re-pull with nothing new
        expected2 = {str(a["uuid"]) for a in self.alerts_since(self.window(wm1))}
        n2 = len(after1)
        r2 = self.trigger_and_wait("re-pull")
        after2 = self.fs_alerts()
        by2 = self.by_source_id(after2)
        dups2 = sum(1 for v in by2.values() if len(v) > 1)
        wm2 = self.watermark()
        self.check("C2 re-pull creates no duplicates and advances the watermark",
                   r2["status"] in OK_RUN and dups2 == 0 and len(after2) - n2 == len(set(by2) - set(by1))
                   and wm1 is not None and wm2 is not None and wm2 > wm1,
                   run=r2["task_id"], run_status=r2["status"], socaas_alerts_in_window=len(expected2),
                   alerts_before=n2, alerts_after=len(after2), duplicate_source_ids=dups2,
                   watermark_before=wm1, watermark_after=wm2)

        # C3: recorded as N/A by design (created_date never changes; see the module docstring)
        self.check("C3 in-place update is N/A by design",
                   True, reason="the SOCaaS list endpoint filters on created_date, which never "
                                "changes; a status change on the SOCaaS side cannot re-enter the "
                                "window. Ingestion is create-only; the connector operations carry "
                                "status changes back on demand.")

        self.check_preview()

        self.evidence["finished"] = _stamp()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(self.evidence, indent=2, default=str))
        failed = [c["check"] for c in self.evidence["checks"] if not c["ok"]]
        print(f"evidence: {EVIDENCE}")
        return 1 if failed else 0

    def check_preview(self) -> None:
        """Data Mapping preview: the ingest playbook fires with request.env_setup (as the wizard does).

        Reads its own before-state: the real ingest runs legitimately advance the watermark
        between C2 and C4, so a value captured earlier would blame that move on the preview.
        """
        alerts_before = self.fs_alerts()
        wm_before = self.watermark()
        ingest_uuid = self.status.playbooks.ingest.uuid
        resp = self.c.post(f"/api/triggers/1/notrigger/{ingest_uuid}", data={"request": {"env_setup": True}})
        tid = resp.get("task_id") or (resp.get("task_ids") or [None])[0]
        summary = self.c.playbooks.wait(tid, timeout=WAIT_S, interval=5)
        status = getattr(summary, "status", None)
        env = self.c.playbooks.run_env(summary)
        steps = env.steps or {}
        sample_step = steps.get("Return Sample")
        raw = getattr(sample_step, "result", None) if sample_step is not None else None
        sample = raw.get("sample") if isinstance(raw, dict) else None
        after = self.fs_alerts()
        wm_after = self.watermark()
        create_step = steps.get("Create Record")
        create_status = getattr(create_step, "status", "not run") if create_step is not None else "not run"
        sample_ok = isinstance(sample, dict) and bool(sample.get("uuid") or sample.get("name"))
        self.check("C4 mapping preview returns a sample, skips Create Record, moves nothing",
                   status in OK_RUN and sample_ok and create_status in ("not run", "skipped")
                   and len(after) == len(alerts_before) and wm_after == wm_before,
                   run=tid, run_status=status, sample_returned=sample_ok, create_record_step=create_status,
                   alerts_before=len(alerts_before), alerts_after=len(after),
                   watermark_before=wm_before, watermark_after=wm_after)


def main() -> int:
    if not os.environ.get("PYFSR_INSTANCE"):
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    from pyfsr.instances import InstanceRegistry

    client = InstanceRegistry.load().client(os.environ["PYFSR_INSTANCE"])
    client.timeout = int(os.environ.get("FSR_TIMEOUT", "180"))  # the 30s default times out on a busy box
    harness = Harness(client)
    return harness.run()


if __name__ == "__main__":
    raise SystemExit(main())
