"""Offline checks for the Playbook Control Panel declarations of the SOCaaS pack.

The settings: and readiness: declarations in playbooks/playbooks.yaml, the checks and
use cases in playbooks/readiness_ui.json, and the compiled _settings_schema and
_readiness carriers in playbooks/playbooks.json must agree, and every help text must
say why and how to fix. Nothing here touches a box.
"""
import json
import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
YAML_PATH = REPO / "playbooks" / "playbooks.yaml"
JSON_PATH = REPO / "playbooks" / "playbooks.json"
UI_PATH = REPO / "playbooks" / "readiness_ui.json"
DOC_SETUP = REPO / "docs" / "setup.md"

WIDGET_CHECK_KINDS = {"system_setting", "record_exists", "setting_changed", "global_variable",
                      "role_permission", "connector_action", "manual"}
SETTING_KINDS = {"text", "textarea", "integer", "select", "ipv4", "email_list", "boolean", "duration"}
GRANTS = {"create", "read", "update", "delete", "execute"}
TABS = {"readiness", "overview", "settings", "actions", "runs", "records", "inputs", "history"}
DOC_RANGES = ("192.0.2.", "198.51.100.", "203.0.113.")
USE_CASE_PLAYBOOKS = [
    "SOCaaS - Take Triage",
    "SOCaaS - Update Alert Status",
    "SOCaaS - Respond on FortiGate",
    "SOCaaS - Onboard FortiGate",
]


def _doc():
    return yaml.safe_load(YAML_PATH.read_text())


def _ui():
    return json.loads(UI_PATH.read_text())


def _playbooks():
    return {pb["name"]: pb for pb in _doc()["playbooks"]}


def _configuration_vars(pb):
    for step in pb["steps"]:
        if step.get("name") == "Configuration" and step.get("type") == "set_variable":
            return step.get("vars") or {}
    return None


def _compiled_steps_with(key):
    for col in json.loads(JSON_PATH.read_text())["data"]:
        for wf in col.get("workflows", []):
            for step in wf.get("steps", []):
                args = step.get("arguments") or {}
                if key in args:
                    yield wf["name"], args


def test_every_use_case_playbook_has_a_configuration_step():
    pbs = _playbooks()
    for name in USE_CASE_PLAYBOOKS:
        assert _configuration_vars(pbs[name]) is not None, name + ": no Configuration step"


def test_settings_are_typed_have_help_and_are_read_by_a_step():
    doc = _doc()
    settings = doc["settings"]
    assert [s["name"] for s in settings] == [
        "gate_webfilter_profile", "gate_ingress_interface", "max_blocks_per_run"]
    body = json.dumps(doc["playbooks"])
    pbs = _playbooks()
    for s in settings:
        assert s["kind"] in SETTING_KINDS, s["name"]
        assert s.get("tooltip", "").strip(), s["name"] + ": needs help text (tooltip)"
        holders = [n for n in USE_CASE_PLAYBOOKS if s["name"] in (_configuration_vars(pbs[n]) or {})]
        assert holders, s["name"] + ": not a var of any Configuration step"
        assert "vars.%s" % s["name"] in body, s["name"] + ": no step reads it"
    cap = next(s for s in settings if s["name"] == "max_blocks_per_run")
    assert cap["kind"] == "integer" and cap["min"] == 1 and cap["max"] == 500


def test_settings_defaults_match_what_the_playbooks_fall_back_to():
    pbs = _playbooks()
    onboard = _configuration_vars(pbs["SOCaaS - Onboard FortiGate"])
    assert onboard["gate_webfilter_profile"] == "default"
    assert onboard["gate_ingress_interface"] == "port1"
    assert _configuration_vars(pbs["SOCaaS - Respond on FortiGate"])["max_blocks_per_run"] == 50


def test_no_setting_for_the_internal_address_skip_list():
    # Internal ranges are never blocked; the skip list is not an operator choice.
    for s in _doc()["settings"]:
        assert not re.search(r"internal|skip|private|rfc|exclude|allow", s["name"], re.I), s["name"]


def test_respond_applies_the_cap_to_both_block_lists():
    respond = _playbooks()["SOCaaS - Respond on FortiGate"]
    collect = next(s for s in respond["steps"] if s["name"] == "Collect Respond Targets")
    text = collect["vars"]["targets"]
    assert "urls[:cap]" in text and "ips[:cap]" in text and "over_cap" in text


def test_readiness_checks_are_complete_and_reference_real_names():
    ui = _ui()
    names = set(USE_CASE_PLAYBOOKS)
    use_case_ids = [u["id"] for u in ui["useCases"]]
    assert len(set(use_case_ids)) == len(use_case_ids)
    check_ids = [c["id"] for c in ui["checks"]]
    assert len(set(check_ids)) == len(check_ids)
    for c in ui["checks"]:
        assert re.fullmatch(r"[a-z0-9_]+", c["id"]), c["id"]
        assert c["kind"] in WIDGET_CHECK_KINDS, c["id"]
        assert c.get("label", "").strip(), c["id"]
        # A plain-language why and the fix: a help text of real length, not a stub.
        assert len(c.get("help", "")) >= 120, c["id"] + ": help must say why and how to fix"
        tags = [c["useCase"]] if isinstance(c.get("useCase"), str) else c.get("useCase", [])
        for tag in tags:
            assert tag in use_case_ids, c["id"] + ": unknown useCase " + tag
        if c["kind"] == "role_permission":
            assert c["grants"] and set(c["grants"]) <= GRANTS, c["id"]
            assert c["role"] and c["module"], c["id"]
        if c["kind"] == "record_exists":
            assert c["module"] and c["where"], c["id"]
        fix = c.get("fix")
        if fix and "run" in fix:
            assert fix["run"] in names, c["id"] + ": fix names no playbook"
        if fix and "url" in fix:
            assert fix["url"].startswith("#/"), c["id"]
    for u in ui["useCases"]:
        assert u["default"] in ("on", "off"), u["id"]
        for r in u["requires"]:
            assert r in use_case_ids, u["id"] + ": requires unknown " + r
        for p in u["playbooks"]:
            assert p in names, u["id"] + ": unknown playbook " + p
        overview = u.get("overview") or {}
        for pane in overview.get("steps") or []:
            assert pane["tab"] in TABS, u["id"] + ": tab " + pane["tab"]
        for act in overview.get("actions") or []:
            assert act["playbook"] in names, u["id"] + ": action playbook " + act["playbook"]


def test_card_default_matches_the_playbooks_active_state():
    # A card that starts on has its playbooks active; a card that starts off has them inactive,
    # so nothing runs (Respond can block on a gate) before the operator switches it on.
    pbs = _playbooks()
    for u in _ui()["useCases"]:
        for name in u["playbooks"]:
            assert bool(pbs[name]["is_active"]) is (u["default"] == "on"), u["id"] + ": " + name


def test_compiled_carriers_hold_the_declaration():
    ui = _ui()
    carriers = [(n, json.loads(a["_readiness"])) for n, a in _compiled_steps_with("_readiness")]
    assert len(carriers) == len(USE_CASE_PLAYBOOKS), "every use-case Configuration step carries the readiness"
    for name, decl in carriers:
        assert decl["v"] == 1, name
        assert decl["checks"] == ui["checks"], name
        assert decl["useCases"] == ui["useCases"], name
        assert [c["name"] for c in decl["connectors"]] == ["fortinet-socaas", "fortigatev2"], name
        for conn in decl["connectors"]:
            assert not any("{{" in n for n in conn["configs"]), name + ": Jinja pin"


def test_compiled_settings_schema_matches_the_yaml():
    schema = {}
    for _, args in _compiled_steps_with("_settings_schema"):
        for s in json.loads(args["_settings_schema"])["settings"]:
            schema.setdefault(s["name"], s)
    assert set(schema) == {s["name"] for s in _doc()["settings"]}


def test_setup_doc_is_public_clean_and_walks_through_each_declared_item():
    text = DOC_SETUP.read_text()
    for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
        assert ip.startswith(DOC_RANGES), "non-documentation address in setup.md: " + ip
    assert not re.search(r"\b20\d\d-\d\d-\d\d\b", text), "setup.md carries a date"
    assert not re.search(r"txph58|svc0|dspille|Dunder|\.lab\b", text, re.I), "lab name in setup.md"
    ui = _ui()
    for item in [c["label"] for c in ui["checks"]] + [u["label"] for u in ui["useCases"]]:
        assert item in text, "setup.md does not walk through: " + item
