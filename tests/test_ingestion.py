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

def test_four_playbook_chain(doc):
    names = {p["name"] for p in doc["playbooks"]}
    assert names == {
        ">> Fortinet FortiGuard SOCaaS > Init Macros",
        "> Fortinet FortiGuard SOCaaS > Fetch",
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










def test_fetch_uses_the_connector_op(doc):
    fetch = by_name(doc)["> Fortinet FortiGuard SOCaaS > Fetch"]
    step = next(s for s in fetch["steps"] if s["name"] == "Fetch")
    assert step["type"] == "connector"
    assert step["connector"] == "fortinet-socaas"
    assert step["operation"] == "get_alert_records"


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
    assert "sourceId" in refreshed and "status" not in refreshed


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

def test_sample_record_is_synthetic_and_prepared(spec_module):
    sample = spec_module.SAMPLE_ALERT
    assert "sample.invalid" in sample["client_name"]
    # the preview record is the real prepared shape, not a hand-built dict
    assert sample["alert_status"] == "Closed" and sample["alert_closure_reason"] == "Resolved"
    assert sample["hostName"] == "FGT_Sample" and sample["deviceSerialNo"] == "FGVMSAMPLE000001"
    assert "<div" in sample["description"]


def test_severity_map_covers_the_documented_values(spec_module):
    for value in ("Critical", "High", "Medium", "Low", "Informational"):
        assert spec_module.SEVERITY_MAP[value]
    assert spec_module.SEVERITY_MAP["critical"] == spec_module.SEVERITY_MAP["Critical"]


def test_status_maps_closed_states():
    import socaas.socaas_alerts as pure
    for value, expected in [("Closed (False Positive)", "Closed"),
                            ("closed(resolved)", "Closed"),
                            ("Closed (No Activity)", "Closed"),
                            ("Confirmed", "Open"),
                            ("Escalated", "Open"),
                            ("", "Open")]:
        assert pure.alert_status(value) == expected, value


def test_name_template_falls_back_when_name_is_blank(spec_module):
    import jinja2
    env = jinja2.Environment()
    render = env.from_string(spec_module.NAME_TEMPLATE).render
    assert render(vars={"item": {"name": "fake alert", "id": 43871}}) == "fake alert"
    assert "43871" in render(vars={"item": {"name": "", "id": 43871}})


def test_no_enrich_playbook_the_op_does_the_reads(doc):
    # The per-alert reads moved into get_alert_records (paced, capped); a separate Enrich playbook
    # looping over them is what timed out on the backfill.
    assert "> Fortinet FortiGuard SOCaaS > Enrich" not in by_name(doc)
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    assert "Enrich Records" not in [s["name"] for s in ingest["steps"]]


def test_create_record_maps_prepared_fields_one_to_one(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    create = next(s for s in ingest["steps"] if s["name"] == "Create Record")
    fields = create["fields"]
    assert fields["description"] == "{{ vars.item.description | default('', true) }}"
    assert fields["sourceTool"] == "FortiGuard SOCaaS"
    for key in ("hostName", "hostIP", "deviceSerialNo", "ticketID",
                "alertDetectionDate", "attachmentNames"):
        assert key in fields, key
        assert "vars.item." + key in fields[key], key
    assert "picklist" in fields["respSlaStatus"]
    assert "alert_type" in fields["type"]


def test_status_and_closure_are_create_only(doc):
    ingest = by_name(doc)["Fortinet FortiGuard SOCaaS > Ingest"]
    create = next(s for s in ingest["steps"] if s["name"] == "Create Record")
    updatable = create["fields"]["__fieldsToUpdate"]
    for key in ("status", "closureReason", "closureNotes", "resolveddate", "state"):
        assert key not in updatable, key + " must be create-only"
    assert "AlertStatus" in create["fields"]["status"] and "Closed" in create["fields"]["status"]
    assert "Closure Reason" in create["fields"]["closureReason"]


def test_type_map_is_the_tenant_picklist(doc, spec_module):
    import socaas.socaas_alerts as pure
    assert set(spec_module.TYPE_MAP) == set(pure.ALERT_TYPE_VALUES)
    assert "Other / Unknown" in spec_module.TYPE_MAP
    assert all(v in pure.ALERT_TYPE_VALUES for v in pure.ALERT_TYPE_MAP.values())


def test_fetch_enrich_limit_is_the_constant(doc):
    import socaas.constants as const
    fetch = by_name(doc)["> Fortinet FortiGuard SOCaaS > Fetch"]
    step = next(s for s in fetch["steps"] if s["name"] == "Fetch")
    assert step["params"]["enrich_limit"] == str(const.ALERT_RECORD_ENRICH_LIMIT)
