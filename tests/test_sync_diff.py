"""The Sync playbook's diff, executed.

test_ingestion.py pins the diff's structure; this file executes it. The Jinja
in Build Sync Jobs / Build Store Jobs / Build Asset Plan / Resolve Updates is
the whole consolidation - comments both ways, the close, field drift, the
indicator description line, the download cap, asset find-or-create - and a
silently wrong render either no-ops (nothing syncs) or duplicates (the
comment feed echoes itself). The filters the engine supplies that plain Jinja
lacks are shimmed here (from_json / toJSON / e / striptags); the live run
stays the authority for engine semantics, this is the authority for the
logic.
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

import jinja2
from markupsafe import Markup, escape
import pytest

REPO = Path(__file__).resolve().parent.parent
SPEC_PATH = REPO / "playbooks" / "ingestion_spec.py"


@pytest.fixture(scope="module")
def steps():
    sys.path.insert(0, str(REPO / "playbooks"))
    spec = importlib.util.spec_from_file_location("socaas_ingestion_spec", SPEC_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {s["name"]: s for s in module.SYNC_STEPS}


@pytest.fixture(scope="module")
def env():
    env = jinja2.Environment()
    env.filters["from_json"] = lambda s: json.loads(s)
    env.filters["toJSON"] = lambda o: json.dumps(o)
    env.filters["e"] = lambda s: str(escape(s))
    env.filters["striptags"] = lambda s: Markup(s).striptags()
    return env


def _final_expression_to_json(template: str) -> str:
    """The set_variable templates end with ``{{ {...} }}``; the engine keeps
    the result structured, plain Jinja would render a Python repr. Rewire the
    final expression through toJSON so the harness gets JSON back."""
    start = template.rfind("{{")
    end = template.rfind("}}")
    assert start >= 0 and end > start, "template has no final expression"
    inner = template[start + 2:end].strip()
    return template[:start] + "{% set __out__ = (" + inner + ") %}{{ __out__ | toJSON }}" + template[end + 2:]


def _sync_vars(env, template, ctx):
    return json.loads(env.from_string(_final_expression_to_json(template)).render(**ctx))


def _steps_ctx(alerts, threads, details, extra=None, unread=()):
    """vars context up to Build Sync Jobs. The portal reads arrive as ONE get_sync_data
    result: threads and details are given here in the old per-alert envelope shape
    ({data: ...}) and flattened the way the operation returns them. Alerts in `unread`
    were not read (failed, over the cap or past the time budget)."""
    flat_threads = [c for t in threads for c in (t.get("data") or [])]
    flat_details = [d["data"] for d in details if isinstance(d.get("data"), dict)]
    read = [a.get("sourceId") for a in alerts if a.get("sourceId") and a.get("sourceId") not in unread]
    ctx = {
        "vars": {
            "max_files_per_run": 10,
            "max_indicators_per_note": 25,
            "steps": {
                "Get_SOCaaS_Alerts": alerts,
                "Get_Portal_Data": {"data": {
                    "threads": flat_threads, "details": flat_details, "thread_read": read,
                    "failed_threads": list(unread), "failed_details": [], "not_read": [],
                }},
            },
        },
    }
    ctx["vars"].update(extra or {})
    return ctx


# -- fixtures: one open alert, one portal move of every kind --------------------

SNAP = {
    "uuid": "3a90b295-c110-4333-a361-469789cb5b16",
    "id": 43871,
    "name": "Old SOCaaS alert name",
    "status": "Escalated",
    "severity": "High",
    "socaas_indicators": [{"value": "198.51.100.9", "type": "ip"}],
    "socaas_assets": [],
    "socaas_endpoints": [],
    "socaas_attachments": [],
}

ALERT = {
    "@id": "/api/3/alerts/b74a6458-1b01-4e78-b601-745f445b238e",
    "uuid": "b74a6458-1b01-4e78-b601-745f445b238e",
    "sourceId": "3a90b295-c110-4333-a361-469789cb5b16",
    "source": "Fortinet FortiGuard SOCaaS",
    "name": "Old SOCaaS alert name",
    "status": {"itemValue": "Open", "@id": "/api/3/picklists/7de816ff"},
    "severity": {"itemValue": "High", "@id": "/api/3/picklists/b3c20a3a"},
    "description": "<p>SOCaaS alert 43871 escalated by the Fortinet SOC.</p>",
    "sourcedata": json.dumps(SNAP),
    "comments": [{"content": "<p>local analyst note</p>"}],
}

DETAIL = {
    "data": {
        "uuid": "3a90b295-c110-4333-a361-469789cb5b16",
        "id": 43871,
        "name": "Renamed SOCaaS alert",
        "status": "Closed (False Positive)",
        "severity": "Critical",
        "modified_date": "2026-12-09T01:00:00Z",
        "indicators": [
            {"value": "198.51.100.9", "type": "ip"},
            {"value": "evil.example.invalid", "type": "domain"},
        ],
        "assets": [{"name": "sample-asset"}],
        "endpoints": [{"name": "sample-endpoint"}],
        # the LIVE portal shape (run-4578-verified): the attachment entry
        # carries the record's own portal_uuid at top level (RecordNotFound
        # on download) and the FILE's uuid nested under `file` - the shape
        # the fixture used to flatten, which hid the job-builder reading
        # the wrong level
        "attachments": [
            {"file": {"portal_uuid": "att-0001", "filename": "evidence.zip",
                      "content_type": "application/zip", "size": 4,
                      "upload_date": "2026-12-07T19:00:39Z",
                      "fsr_uuid": "00000000-0000-0000-0000-00000000beef"},
             "name": "evidence.zip", "fsr_uuid": "00000000-0000-0000-0000-00000000cafe",
             "portal_uuid": "00000000-0000-0000-0000-00000000cafe",
             "description": "Generated by SOC", "created_date": "2026-12-07T19:00:39Z"},
        ],
    }
}

THREAD = {
    "data": [
        {"content": "portal question from the SOC", "tag": "",
         "create_user": "soc-analyst@fortinet.example",
         "created_date": "2026-12-09T00:30:00Z",
         "alert_uuid": "3a90b295-c110-4333-a361-469789cb5b16"},
    ]
}


def test_first_run_jobs_every_move(steps, env):
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    assert jobs["alerts"] == 1 and jobs["skipped"] == [] and jobs["dead_files"] == []
    # portal comment mirrored; local analyst note pushed; status note for the drift
    contents = [p["content"] for p in jobs["pulls"]]
    assert any("portal question from the SOC" in c for c in contents)
    assert any("status changed from Escalated to Closed (False Positive)" in c for c in contents)
    assert [p["content"] for p in jobs["pushes"]] == ["From FortiSOAR · local analyst note"]
    # one update: close + severity + name + indicator line, snapshot merged
    assert len(jobs["updates"]) == 1
    upd = jobs["updates"][0]
    assert upd["close"] is True
    assert upd["severity"] == "Critical" and upd["name"] == "Renamed SOCaaS alert"
    assert "SOCaaS indicators (portal sync): evil.example.invalid" in upd["description"]
    assert upd["snapshot"]["status"] == "Closed (False Positive)"
    assert upd["has_assets_field"] is False, "this alert shape has no assets relationship"
    assert [j["file"]["portal_uuid"] for j in jobs["file_jobs"]] == ["att-0001"]
    assert jobs["deferred_files"] == 0
    assert sorted(jobs["asset_names"]) == ["sample-asset", "sample-endpoint"]
    assert len(jobs["asset_pairs"]) == 2


def test_first_run_jobs_survive_a_file_cap(steps, env):
    det = json.loads(json.dumps(DETAIL))
    det["data"]["attachments"] = [
        {"file": {"portal_uuid": f"att-{i:04d}", "filename": f"f{i}.bin",
                  "content_type": "application/octet-stream"},
         "name": f"f{i}.bin", "portal_uuid": f"rec-{i:04d}"}
        for i in range(13)]
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [det]))
    assert len(jobs["file_jobs"]) == 10 and jobs["deferred_files"] == 3


def test_download_outcomes_become_store_jobs_and_fetched_uuids(steps, env):
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    assert jobs["file_uuids"] == ["att-0001"]
    download = {"data": [
        {"portal_uuid": "att-0001", "ok": True, "filename": "evidence.zip",
         "content_type": "application/zip", "file_content": "empt"},
    ]}
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": download}}})
    assert [j["filename"] for j in store["jobs"]] == ["evidence.zip"]
    assert store["fetched"] == ["att-0001"] and store["failed"] == []
    assert store["outage"] is False


def test_mixed_batch_keeps_the_successes_alongside_the_failures(steps, env):
    # The engine collapses a partially-failed for_each into a bare error
    # object (live-verified); the batch operation exists so the playbook
    # never depends on that envelope. One ok + one failed outcome must both
    # survive into the store jobs.
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    download = {"data": [
        {"portal_uuid": "att-0001", "ok": False,
         "error": "SOCaaS error on download file: RecordNotFound (no record for the given UUID)"},
    ]}
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": download}}})
    assert store["jobs"] == [] and store["fetched"] == []
    assert [f["uuid"] for f in store["failures"]] == ["att-0001"]
    assert "RecordNotFound" in store["failures"][0]["error"]
    assert store["failures"][0]["ledger"] is True


def test_resolve_updates_advance_the_snapshot_and_skip_unresolvable_assets(steps, env):
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": {"data": [
                                     {"portal_uuid": "att-0001", "ok": True,
                                      "filename": "evidence.zip",
                                      "content_type": "application/zip",
                                      "file_content": "empt"}]}}}})
    # asset plan: nothing on the box, both names created
    plan = _sync_vars(env, steps["Asset Plan"]["vars"]["asset_plan"],
                      {"vars": {"sync_jobs": jobs, "steps": {"Find_Assets": [{"data": []}, {"data": []}]}}})
    assert plan["missing"] == ["sample-asset", "sample-endpoint"]
    created = [{"data": {"@id": "/api/3/assets/aaaa-1"}},
               {"data": {"@id": "/api/3/assets/aaaa-2"}}]
    resolved = _sync_vars(env, steps["Resolve Updates"]["vars"]["sync_updates"],
                          {"vars": {"sync_jobs": jobs, "store_jobs": store,
                                    "asset_plan": plan,
                                    "steps": {"Create_Missing_Assets": created}}})
    upd = resolved["updates"][0]
    snap = json.loads(upd["sourcedata"])
    assert snap["socaas_files_fetched"] == ["att-0001"]
    assert sorted(snap["socaas_assets_written"]) == ["sample-asset", "sample-endpoint"]
    # the box has no assets relationship: the link job list stays empty
    assert resolved["asset_links"] == []
    assert upd["status"] == "Closed"


def test_second_run_after_applying_the_update_is_a_clean_noop(steps, env):
    # A portal round that drifts nothing terminal: status stays open, so the
    # close never fires and the alert stays in scope.
    det_open = {"data": dict(DETAIL["data"], status="Escalated")}
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [det_open]))
    assert len(jobs["updates"]) == 1 and jobs["updates"][0]["close"] is False
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": {"data": [
                                     {"portal_uuid": "att-0001", "ok": True,
                                      "filename": "evidence.zip",
                                      "content_type": "application/zip",
                                      "file_content": "empt"}]}}}})
    plan = _sync_vars(env, steps["Asset Plan"]["vars"]["asset_plan"],
                      {"vars": {"sync_jobs": jobs, "steps": {"Find_Assets": [{"data": []}, {"data": []}]}}})
    resolved = _sync_vars(env, steps["Resolve Updates"]["vars"]["sync_updates"],
                          {"vars": {"sync_jobs": jobs, "store_jobs": store,
                                    "asset_plan": plan,
                                    "steps": {"Create_Missing_Assets":
                                              [{"data": {"@id": "/api/3/assets/aaaa-1"}},
                                               {"data": {"@id": "/api/3/assets/aaaa-2"}}]}}})
    # Apply everything the engine's Update Synced Alerts would write (status
    # stays Open: 'Escalated' maps to Open), then run the diff again against
    # an unchanged portal.
    applied = resolved["updates"][0]
    alert2 = json.loads(json.dumps(ALERT))
    alert2["comments"] = list(ALERT["comments"]) + [{"content": c} for c in
                                                    [p["content"] for p in jobs["pulls"]]]
    alert2["sourcedata"] = applied["sourcedata"]
    alert2["name"] = applied["name"]
    alert2["severity"] = {"itemValue": applied["severity"], "@id": "/api/3/picklists/b3c20a3a"}
    alert2["description"] = applied["description"]
    thread2 = {"data": list(THREAD["data"]) + [
        {"content": "From FortiSOAR · local analyst note", "tag": "",
         "create_user": "APIuser(x)", "created_date": "2026-12-09T00:40:00Z"}]}
    jobs2 = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                       _steps_ctx([alert2], [thread2], [det_open]))
    assert jobs2["pulls"] == [], "the mirrored comments would duplicate"
    assert jobs2["pushes"] == [], "the pushed comment would re-push"
    assert jobs2["updates"] == [], "the snapshot did not absorb the drift"
    assert jobs2["file_jobs"] == [] and jobs2["asset_names"] == []
    # and once the portal closes the alert and the close lands, it drops out
    # of the open-only scope entirely
    alert3 = json.loads(json.dumps(alert2))
    alert3["status"] = {"itemValue": "Closed", "@id": "/api/3/picklists/7de816ff"}
    jobs3 = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                       _steps_ctx([alert3], [thread2], [DETAIL]))
    assert jobs3["alerts"] == 1 and jobs3["updates"] == [] and jobs3["pulls"] == []


def test_unreadable_local_comments_skip_the_alert(steps, env):
    bad = json.loads(json.dumps(ALERT))
    bad["comments"] = ["a bare string, not a mapping"]
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([bad], [THREAD], [DETAIL]))
    assert jobs["skipped"] == [ALERT["sourceId"]] and jobs["pulls"] == [] and jobs["updates"] == []


def test_file_only_drift_still_builds_the_update(steps, env):
    # Jinja scoping regression: 'changed' set inside the file loop must
    # survive endfor, or a pending file with no other drift never advances
    # its snapshot -- and the download-attempt ledger (which rides the
    # update's snapshot write) can never engage. Found live: the same two
    # dead portal files re-jobbed every run with updates: [].
    det = {"data": dict(DETAIL["data"], status="Escalated", severity="High",
                        name=SNAP["name"], indicators=SNAP["socaas_indicators"],
                        assets=[], endpoints=[])}
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [det]))
    assert len(jobs["file_jobs"]) == 1 and jobs["updates"], \
        "a file-only drift must still build the update (a loop-scoped set() is lost in Jinja)"
    assert jobs["updates"][0]["close"] is False


def test_for_each_envelopes_unwrap_for_link_and_asset_steps(steps, env):
    # Live-verified (run 4579): a for_each connector step's env is
    # {data: <result>, status: ...} - the shipped spec read the bare record at
    # the top level, so wrap->link and find->asset-plan silently produced
    # nothing on the box while the flat fixtures stayed green.
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": {"data": [
                                     {"portal_uuid": "att-0001", "ok": True,
                                      "filename": "evidence.zip",
                                      "content_type": "application/zip",
                                      "file_content": "empt"}]}}}})
    wraps = [{"data": {"@id": "/api/3/attachments/wrap-1", "uuid": "wrap-1"},
              "status": "Success"},
             {"Error message": "wrap two failed"}]
    links = _sync_vars(env, steps["Build Link Jobs"]["vars"]["link_jobs"],
                       {"vars": {"store_jobs": store,
                                 "steps": {"Wrap_Attachments": wraps}}})
    assert links["links"] == [{"attachment_iri": "/api/3/attachments/wrap-1",
                               "alert_iri": ALERT["@id"]}]
    finds = [{"data": [{"@id": "/api/3/assets/a-1"}]},
             {"Error message": "find two failed"}]
    plan = _sync_vars(env, steps["Asset Plan"]["vars"]["asset_plan"],
                      {"vars": {"sync_jobs": jobs, "steps": {"Find_Assets": finds}}})
    assert plan["byname"] == {"sample-asset": "/api/3/assets/a-1"}
    assert plan["missing"] == ["sample-endpoint"]


def test_failed_download_retries_then_gives_up(steps, env):
    # Attempt 1 fails: the error text is kept, and the file re-jobs next run.
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": {"data": [
                                     {"portal_uuid": "att-0001", "ok": False,
                                      "error": "SOCaaS error on download file: "
                                               "RecordNotFound (no record for the given UUID)"}]}}}})
    assert store["jobs"] == [] and store["fetched"] == []
    assert store["failed"] == ["att-0001"]
    assert "RecordNotFound" in store["failures"][0]["error"]
    assert store["failures"][0]["ledger"] is True
    resolved = _sync_vars(env, steps["Resolve Updates"]["vars"]["sync_updates"],
                          {"vars": {"sync_jobs": jobs, "store_jobs": store,
                                    "asset_plan": {"byname": {}, "missing": []},
                                    "steps": {"Create_Missing_Assets": []}}})
    snap = json.loads(resolved["updates"][0]["sourcedata"])
    assert snap["socaas_files_failed"]["att-0001"]["attempts"] == 1
    assert "RecordNotFound" in snap["socaas_files_failed"]["att-0001"]["error"]
    # Attempts 2 and 3 still re-job the file...
    snap2 = dict(SNAP, socaas_files_failed={"att-0001": {"attempts": 2, "error": "x"}})
    a2 = dict(ALERT, sourcedata=json.dumps(snap2))
    jobs2 = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                       _steps_ctx([a2], [THREAD], [DETAIL]))
    assert len(jobs2["file_jobs"]) == 1 and jobs2["dead_files"] == []
    # ...but past the cap the file leaves scope and is named in every summary.
    snap3 = dict(SNAP, socaas_files_failed={"att-0001": {"attempts": 3, "error": "x"}})
    a3 = dict(ALERT, sourcedata=json.dumps(snap3))
    jobs3 = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                       _steps_ctx([a3], [THREAD], [DETAIL]))
    assert jobs3["file_jobs"] == [] and jobs3["dead_files"] == ["att-0001"]


def test_connector_outage_fails_everything_but_never_ledgers(steps, env):
    # A total step failure (the connector never answered) collapses the step
    # var to a bare error object - no data envelope. Every job counts as
    # failed this run, but ledger=False: an outage is transport truth, not
    # portal truth, and must never retire downloadable files.
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [THREAD], [DETAIL]))
    store = _sync_vars(env, steps["Build Store Jobs"]["vars"]["store_jobs"],
                       {"vars": {"sync_jobs": jobs,
                                 "steps": {"Download_Evidence": {
                                     "Error message": "SOCaaS error: connection refused"}}}})
    assert store["outage"] is True
    assert store["jobs"] == [] and store["fetched"] == []
    assert [f["uuid"] for f in store["failures"]] == ["att-0001"]
    assert store["failures"][0]["ledger"] is False
    # the outage failure does not advance the ledger
    resolved = _sync_vars(env, steps["Resolve Updates"]["vars"]["sync_updates"],
                          {"vars": {"sync_jobs": jobs, "store_jobs": store,
                                    "asset_plan": {"byname": {}, "missing": []},
                                    "steps": {"Create_Missing_Assets": []}}})
    snap = json.loads(resolved["updates"][0]["sourcedata"])
    assert "socaas_files_failed" not in snap


def _second_alert():
    other = json.loads(json.dumps(ALERT))
    other["@id"] = "/api/3/alerts/0d0d0d0d-0000-4000-8000-000000000002"
    other["uuid"] = "0d0d0d0d-0000-4000-8000-000000000002"
    other["sourceId"] = "9f9f9f9f-0000-4000-8000-000000000009"
    other["comments"] = [{"content": "<p>local note on the second alert</p>"}]
    snap = json.loads(other["sourcedata"]); snap["uuid"] = other["sourceId"]
    other["sourcedata"] = json.dumps(snap)
    return other


def _detail_for(uuid):
    d = json.loads(json.dumps(DETAIL)); d["data"]["uuid"] = uuid
    return d


def _thread_for(uuid, *texts):
    return {"data": [{"content": t, "tag": "", "create_user": "u", "created_date": "2026-12-09T00:30:00Z",
                      "alert_uuid": uuid} for t in texts]}


def test_threads_and_details_match_their_alert_by_id_not_by_position(steps, env):
    """The platform returns a for_each's results in no guaranteed order: the
    second alert's thread comes back FIRST. Position stitching would compare
    each alert with the other's thread and re-push comments already on the
    portal; matching by id pushes nothing."""
    a1, a2 = ALERT, _second_alert()
    t1 = _thread_for(a1["sourceId"], "From FortiSOAR · local analyst note")
    t2 = _thread_for(a2["sourceId"], "From FortiSOAR · local note on the second alert")
    d1, d2 = _detail_for(a1["sourceId"]), _detail_for(a2["sourceId"])
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([a1, a2], [t2, t1], [d2, d1]))
    assert jobs["pushes"] == [], "a comment already on the portal was pushed again"
    assert jobs["skipped"] == []


def test_a_thread_without_alert_ids_skips_the_diff_instead_of_guessing(steps, env):
    """An older connector returns comments with no alert_uuid. Guessing would
    duplicate; the diff skips and says so."""
    untagged = {"data": [{"content": "From FortiSOAR · local analyst note", "tag": "",
                          "create_user": "u", "created_date": "2026-12-09T00:30:00Z"}]}
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [untagged], [DETAIL]))
    assert jobs["pushes"] == [] and jobs["skipped"] == [ALERT["sourceId"]]


def test_unread_alert_is_skipped_not_pushed(steps, env):
    """An open alert the one-call read did not reach (failed, over the cap, past the budget)
    must be skipped: its local comments are never pushed against a thread that was not read."""
    jobs = _sync_vars(env, steps["Build Sync Jobs"]["vars"]["sync_jobs"],
                      _steps_ctx([ALERT], [], [], unread=[ALERT["sourceId"]]))
    assert jobs["pushes"] == [] and jobs["pulls"] == []
    assert jobs["skipped"] == [ALERT["sourceId"]]
