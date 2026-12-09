"""The ingestion collection: structure, mapping wiring, and template contract.

Renders playbooks/ingestion_spec.py's spec in-process (no YAML file read) and
asserts the properties the live run depends on, so a template or spec change
that would break the wizard fails here first.
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SPEC_PATH = REPO / "playbooks" / "ingestion_spec.py"


@pytest.fixture(scope="module")
def spec_module():
    sys.path.insert(0, str(REPO / "playbooks"))
    spec = importlib.util.spec_from_file_location("socaas_ingestion_spec", SPEC_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def doc(spec_module):
    version = json.loads((REPO / "info.json").read_text())["version"]
    return spec_module.ingestion_template(spec_module.build_spec(version))


def by_name(doc):
    return {p["name"]: p for p in doc["playbooks"]}


# -- the chain -----------------------------------------------------------------

def test_five_playbook_chain(doc):
    names = {p["name"] for p in doc["playbooks"]}
    assert names == {
        ">> Fortinet FortiGuard SOCaaS > Init Macros",
        "> Fortinet FortiGuard SOCaaS > Fetch",
        "> Fortinet FortiGuard SOCaaS > Enrich",
        "Fortinet FortiGuard SOCaaS > Ingest",
        "> Fortinet FortiGuard SOCaaS > Sync",
    }


def test_sync_is_a_schedule_playbook(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    start = sync["steps"][0]
    # Scheduled: fired by a schedule, not an analyst and not a record -- no
    # module, no input prompt -- and the template wires it into the first
    # author step.
    assert start["type"] == "start"
    assert start.get("module") is None
    assert start.get("requires_record") is False
    assert start["next"] == sync["steps"][1]["name"]


def test_sync_scope_is_open_alerts_client_side(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    find = next(s for s in sync["steps"] if s["name"] == "Get SOCaaS Alerts")
    # sourceId + source in the query (a sourceId alone would match other
    # sources' records); the OPEN scope is applied against each record's own
    # status display value in the diff, not as a picklist filter here --
    # picklist query semantics differ per box, and a client-side check cannot
    # silently match nothing.
    fields = {f["field"] for f in find["filters"]}
    assert fields == {"sourceId", "source"}
    build = next(s for s in sync["steps"] if s["name"] == "Build Sync Jobs")
    body = json.dumps(build["vars"])
    assert "'open'" in body, "the diff never applies the open-only scope"


def test_sync_diff_keys_off_the_snapshot(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    build = next(s for s in sync["steps"] if s["name"] == "Build Sync Jobs")
    body = json.dumps(build["vars"])
    for key in ("socaas_indicators", "socaas_files_fetched", "socaas_assets_written", "status"):
        assert key in body, "the diff never reads the snapshot's " + key
    resolve = next(s for s in sync["steps"] if s["name"] == "Resolve Updates")
    rbody = json.dumps(resolve["vars"])
    for key in ("socaas_files_fetched", "socaas_assets_written"):
        assert key in rbody, "Resolve never advances the snapshot's " + key


def test_sync_close_is_independent_of_the_note(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    build = next(s for s in sync["steps"] if s["name"] == "Build Sync Jobs")
    body = json.dumps(build["vars"])
    # The close fires off the fresh detail's status and the record's own Open,
    # not off snapshot drift -- an alert the portal closed before this
    # playbook shipped still closes on its first sync. The drift note keeps
    # its own snapshot comparison.
    assert "false positive" in body and "startswith('closed')" in body
    assert "'close'" in body
    update = next(s for s in sync["steps"] if s["name"] == "Update Synced Alerts")
    assert "picklist(vars.item.status)" in update["fields"]["status"], \
        "status must be normalized through the AlertStatus picklist"


def test_sync_indicators_land_in_the_description(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    build = next(s for s in sync["steps"] if s["name"] == "Build Sync Jobs")
    body = json.dumps(build["vars"])
    assert "SOCaaS indicators (portal sync): " in body, \
        "new indicators must be appended to the description (the field the platform's " \
        "indicator-extraction automation reads)"
    resolve = next(s for s in sync["steps"] if s["name"] == "Resolve Updates")
    assert json.dumps(resolve["vars"]).count("description") >= 1


def test_sync_evidence_is_capped_and_retry_safe(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    config = next(s for s in sync["steps"] if s["name"] == "Configuration")
    assert config["vars"]["max_files_per_run"] > 0
    build = next(s for s in sync["steps"] if s["name"] == "Build Sync Jobs")
    assert "max_files_per_run" in json.dumps(build["vars"]), "the download cap is never applied"
    # Only successful downloads may advance socaas_files_fetched.
    store = next(s for s in sync["steps"] if s["name"] == "Build Store Jobs")
    assert "fetched" in json.dumps(store["vars"])


def test_sync_assets_find_or_create_then_link(doc):
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    names = [s["name"] for s in sync["steps"]]
    assert names.index("Find Assets") < names.index("Asset Plan") < \
        names.index("Create Missing Assets") < names.index("Resolve Updates")
    find = next(s for s in sync["steps"] if s["name"] == "Find Assets")
    assert find["module"] == "assets"
    create = next(s for s in sync["steps"] if s["name"] == "Create Missing Assets")
    assert create["module"] == "assets"
    link = next(s for s in sync["steps"] if s["name"] == "Link Assets to Alerts")
    assert link["module"] == "alerts" and "assets" in link["fields"]


def test_sync_connector_steps_have_model_valid_mocks(doc, spec_module):
    from typed import validate_step_output
    import pytest as _pytest
    sys.path.insert(0, str(REPO))
    sync = by_name(doc)["> Fortinet FortiGuard SOCaaS > Sync"]
    problems = []
    for step in sync["steps"]:
        if step.get("type") != "connector" or step.get("connector") != "fortinet-socaas":
            continue
        try:
            validate_step_output(step["operation"], step["mock_result"])
        except Exception as err:
            problems.append("%s: %s" % (step["name"], str(err).splitlines()[0][:140]))
    assert not problems, "\n".join(problems)


def test_enrich_chain_is_details_then_thread_then_merge(doc):
    enrich = by_name(doc)["> Fortinet FortiGuard SOCaaS > Enrich"]
    steps = enrich["steps"]
    assert [s["name"] for s in steps] == [
        "Start", "Get Alert Details", "Get Comment Thread", "Merge Enrichment",
        "Return Enriched Records",
    ]
    details = next(s for s in steps if s["name"] == "Get Alert Details")
    thread = next(s for s in steps if s["name"] == "Get Comment Thread")
    # Sequential and draft-aligned: both read the same loop item, so Merge can
    # stitch threads and details back onto drafts by position.
    assert details["operation"] == "get_alert_details"
    assert details["params"]["alert_uuid"] == "{{ vars.item.uuid }}"
    assert details["ignore_errors"] is True, "a degraded portal call must not kill the window"
    assert thread["operation"] == "get_comment_list"
    assert thread["params"]["uuid"] == "{{ vars.item.uuid }}"
    assert thread["ignore_errors"] is True


def test_merge_lays_socaas_fields_on_the_drafts(doc):
    enrich = by_name(doc)["> Fortinet FortiGuard SOCaaS > Enrich"]
    merge = next(s for s in enrich["steps"] if s["name"] == "Merge Enrichment")
    body = json.dumps(merge["vars"])
    for key in ("socaas_events", "socaas_indicators", "socaas_assets",
                "socaas_endpoints", "socaas_attachments", "socaas_comments",
                "socaas_last_comment_date"):
        assert key in body, "merge never computes " + key


def test_ingest_runs_enrichment_before_the_create(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    names = [s["name"] for s in ingest["steps"]]
    assert names.index("Enrich Records") < names.index("Adopt Enriched Records") < names.index("Create Record"), \
        "enrichment must sit between the mapped drafts and the write"
    enrich_step = next(s for s in ingest["steps"] if s["name"] == "Enrich Records")
    assert enrich_step["target"] == "> Fortinet FortiGuard SOCaaS > Enrich"
    assert "drafts" in (enrich_step.get("child_args") or {})
    adopt = next(s for s in ingest["steps"] if s["name"] == "Adopt Enriched Records")
    assert "vars.steps.Enrich_Records.records" in adopt["vars"]["incident_source_data"], \
        "the write must consume the enriched list, with the raw drafts as fallback"


def test_description_template_reads_the_enriched_fields_with_defaults(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    cr = next(s for s in ingest["steps"] if s["name"] == "Create Record")
    desc = cr["fields"]["description"]
    for key in ("socaas_indicators", "socaas_comments", "socaas_events"):
        assert key in desc, "description never shows " + key
    # Every socaas read must carry a default, so the wizard's mapping preview
    # (raw fetch records, pre-enrichment) and a degraded run still render.
    for chunk in desc.split("vars.item.socaas_")[1:]:
        assert "default(" in chunk[:120], "socaas field read without a default: " + chunk[:60]


def test_fetch_uses_the_connector_op(doc):
    fetch = by_name(doc)["> Fortinet FortiGuard SOCaaS > Fetch"]
    step = next(s for s in fetch["steps"] if s["name"] == "Fetch")
    assert step["type"] == "connector"
    assert step["connector"] == "fortinet-socaas"
    assert step["operation"] == "get_alert_list"


def test_fetch_window_is_the_watermark(doc):
    fetch = by_name(doc)["> Fortinet FortiGuard SOCaaS > Fetch"]
    step = next(s for s in fetch["steps"] if s["name"] == "Fetch")
    assert step["params"]["created_date_from"] == "{{ vars.window_from }}"
    assert step["params"]["created_date_to"] == "{{ vars.curr_timestamp }}"


def test_ingest_upserts_on_the_socaas_uuid(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    create = next(s for s in ingest["steps"] if s["name"] == "Create Record")
    assert create["is_upsert"] is True
    assert create["fields"]["sourceId"] == "{{ vars.item.uuid | string }}"
    # the watermark moves LAST so a failed write re-reads its window
    names = [s["name"] for s in ingest["steps"]]
    assert names.index("Create Record") < names.index("Update Last Pull Time")


def test_state_is_create_only_never_reset(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    create = next(s for s in ingest["steps"] if s["name"] == "Create Record")
    refreshed = json.loads(create["fields"]["__fieldsToUpdate"]
                           .replace("{{ ", "").replace(" }}", "").replace("'", '"'))
    assert "state" not in refreshed
    assert "sourceId" in refreshed and "status" in refreshed


def test_mapping_preview_branch(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    decision = next(s for s in ingest["steps"] if s["name"] == "Mapping Preview")
    conditions = json.dumps(decision["conditions"])
    assert "env_setup" in conditions
    displays = [c["display"] for c in decision["conditions"]]
    assert "Mapping Preview" in displays and "Ingest" in displays


def test_start_form_carries_the_mssp_client_field(doc):
    fetch = by_name(doc)["> Fortinet FortiGuard SOCaaS > Fetch"]
    start = next(s for s in fetch["steps"] if s["name"] == "Start")
    names = [f.get("name") for f in start["configuration_schema"]]
    assert "client_uuid" in names
    assert "backfill_days" in names and "max_items" in names


def test_fetch_params_carry_the_optional_client(doc):
    fetch = by_name(doc)["> Fortinet FortiGuard SOCaaS > Fetch"]
    step = next(s for s in fetch["steps"] if s["name"] == "Fetch")
    assert step["params"]["client_uuid"] == "{{ vars.client_uuid | default('', true) }}"


# -- mapping -------------------------------------------------------------------

def test_sample_record_is_synthetic(spec_module):
    sample = spec_module.SAMPLE_ALERT
    assert "sample.invalid" in sample["client_name"]
    assert sample["affected_endpoint"].endswith("sample.invalid")


def test_severity_map_covers_the_documented_values(spec_module):
    for value in ("Critical", "High", "Medium", "Low", "Informational"):
        assert spec_module.SEVERITY_MAP[value]
    assert spec_module.SEVERITY_MAP["critical"] == spec_module.SEVERITY_MAP["Critical"]


def test_status_expr_maps_closed_states(spec_module):
    import jinja2
    env = jinja2.Environment()
    render = env.compile_expression(spec_module.STATUS_EXPR)
    for value, expected in [("Closed (False Positive)", "Closed"),
                            ("closed(resolved)", "Closed"),
                            ("Confirmed", "Open"),
                            ("New", "Open"),
                            ("", "Open")]:
        assert render(vars={"item": {"status": value}}) == expected, value


def test_name_template_falls_back_when_name_is_blank(spec_module):
    import jinja2
    env = jinja2.Environment()
    render = env.from_string(spec_module.NAME_TEMPLATE).render
    assert render(vars={"item": {"name": "fake alert", "id": 43871}}) == "fake alert"
    assert "43871" in render(vars={"item": {"name": "", "id": 43871}})
