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

def test_three_playbook_chain(doc):
    names = {p["name"] for p in doc["playbooks"]}
    assert names == {
        ">> Fortinet FortiGuard SOCaaS > Init Macros",
        "> Fortinet FortiGuard SOCaaS > Fetch",
        "Fortinet FortiGuard SOCaaS > Ingest",
    }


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
