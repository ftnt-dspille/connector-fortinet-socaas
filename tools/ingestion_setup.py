#!/usr/bin/env python3
"""Set up the Data Ingestion Wizard for the SOCaaS connector on one box, with the schedule left DISABLED.

The wizard's writes (the per-config collection, the cloned playbooks, the periodic task and the
data-import record) come from pyfsr's ensure_ingestion: idempotent, so a second run changes nothing.
The schedule is created disabled. Enable it in the Data Ingestion screen when a poller is wanted.

The optional MSSP Client UUID is written into the wizard's Start form (the cloned Fetch playbook's
configuration_schema) from the environment, so a live run needs no UI step. A second run only
writes a field whose value differs.

Environment (read at run time, never printed):
  PYFSR_INSTANCE  pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG     connector configuration name (default "SOCaaS")
  LIVE_CLIENT_UUID   optional: scope ingestion to one MSSP client
  LIVE_BACKFILL_DAYS optional: override the Initial Backfill (Days) start field
                     (use a wider window when the account's newest alert is
                     older than the default 7 days)

Usage (through make): make ingestion-setup INSTANCE=<alias>
"""
from __future__ import annotations

import json
import os
import sys

CONNECTOR = "fortinet-socaas"
CRON = "*/15 * * * *"  # the cadence once enabled; the schedule is created disabled


def config_name() -> str:
    return os.environ.get("LIVE_CONFIG") or "SOCaaS"


def client():
    from pyfsr.instances import InstanceRegistry

    return InstanceRegistry.load().client(os.environ["PYFSR_INSTANCE"])


def prime_fetch_inputs(c, fetch_uuid: str, values: dict[str, str]) -> list[str]:
    """Write the wizard's Start-form values into the cloned Fetch playbook.

    The platform's wizard bakes the analyst's Start-form entries into the fetch's
    Configuration set_variable step as literal values (the Start step's configuration_schema
    is only the form definition; the workflow engine never reads it). The schema default is
    aligned too, so the UI pre-fills the same value. Only fields whose value differs are
    written, so a second run changes nothing.
    """
    wf = c.playbooks.get_definition(fetch_uuid)
    raw = wf.to_dict() if hasattr(wf, "to_dict") else wf
    steps = raw.get("steps") or []
    changed: list[str] = []
    for s in steps:
        name = s.get("name")
        if name == "Start":
            sv = (s.get("arguments") or {}).get("step_variables") or {}
            cs = sv.get("_configuration_schema")
            if cs is None:
                continue
            fields = json.loads(cs) if isinstance(cs, str) else cs
            for field in fields:
                if field.get("name") in values and field.get("value") != values[field["name"]]:
                    field["value"] = values[field["name"]]
            sv["_configuration_schema"] = json.dumps(fields)
        elif name == "Configuration":
            args = s.get("arguments") or {}
            for key, value in values.items():
                if key in args and args[key] != value:
                    args[key] = value
                    changed.append(key)
    if changed:
        c.playbooks.update(fetch_uuid, steps=steps)
    return changed


def main() -> int:
    if not os.environ.get("PYFSR_INSTANCE"):
        print("set PYFSR_INSTANCE to the box alias", file=sys.stderr)
        return 2
    c = client()
    result = c.connectors.ensure_ingestion(CONNECTOR, config=config_name(), cron=CRON, enabled=False)
    status = c.connectors.ingestion_status(CONNECTOR, config=config_name(), live_schedule=True)
    values: dict[str, str] = {}
    if os.environ.get("LIVE_CLIENT_UUID"):
        values["client_uuid"] = os.environ["LIVE_CLIENT_UUID"]
    if os.environ.get("LIVE_BACKFILL_DAYS"):
        values["backfill_days"] = os.environ["LIVE_BACKFILL_DAYS"]
    changed = prime_fetch_inputs(c, status.playbooks.fetch.uuid, values) if values else []
    print(json.dumps({"existed": result.existed, "configured": status.configured,
                      "schedule_enabled": status.schedule_enabled,
                      "fetch_inputs_set": changed}))
    return 0 if status.configured and status.schedule_enabled is False else 1


if __name__ == "__main__":
    raise SystemExit(main())
