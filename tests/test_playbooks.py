"""Playbook checks: every connector step's mock_result validates against the
operation's typed output model, the start steps deliver their inputs, and the
compiled JSON matches the YAML."""
import json
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from typed import validate_step_output

REPO = Path(__file__).resolve().parent.parent
YAML_PATH = REPO / "playbooks" / "playbooks.yaml"
JSON_PATH = REPO / "playbooks" / "playbooks.json"


def _use_case_playbooks():
    return yaml.safe_load(YAML_PATH.read_text())["playbooks"]


def _connector_steps():
    for pb in _use_case_playbooks():
        for step in pb["steps"]:
            if step.get("type") == "connector":
                yield pb["name"], step


SETUP_INPUTS = {"SOCaaS - Onboard FortiGate": ["gate", "profile", "srcintf"]}


def test_use_case_playbooks():
    names = [pb["name"] for pb in _use_case_playbooks()]
    assert names == [
        "SOCaaS - Take Triage",
        "SOCaaS - Update Alert Status",
        "SOCaaS - Respond on FortiGate",
        "SOCaaS - Onboard FortiGate",
        "SOCaaS - Push Comment",
    ]


def test_every_connector_step_has_a_model_valid_mock_result():
    problems = []
    for pb_name, step in _connector_steps():
        if step.get("connector") not in (None, "fortinet-socaas"):
            # cyops_utilities steps (Fetch Evidence's store/wrap pair) belong
            # to the platform, not this connector; their mock_results are
            # transcribed from live probes of the real op outputs.
            continue
        op = step.get("operation")
        mock = step.get("mock_result")
        if mock is None:
            problems.append("%s/%s: no mock_result" % (pb_name, step["name"]))
            continue
        if op == "attach_indicators" and mock == []:
            # FSR's own utility; the platform catalog declares an empty output
            # schema and no downstream step reads the result.
            continue
        try:
            validate_step_output(op, mock)
        except (ValidationError, KeyError) as err:
            problems.append("%s/%s: mock_result does not validate against %s (%s)"
                            % (pb_name, step["name"], op, str(err).splitlines()[0][:160]))
    assert not problems, "\n".join(problems)


RECORD_DRIVEN = {
    "SOCaaS - Take Triage",
    "SOCaaS - Respond on FortiGate",
}


def test_start_steps_deliver_their_inputs():
    for pb in _use_case_playbooks():
        start = pb["steps"][0]
        if pb["name"] == "SOCaaS - Push Comment":
            # Event-driven: fires when a comment is created, reads the trigger
            # record, takes no input and is off until someone turns it on.
            assert start["type"] == "start_on_create", pb["name"]
            assert start.get("module") == "comments", pb["name"]
            assert pb.get("is_active") is False, pb["name"]
            continue
        assert start["type"] == "start", pb["name"]
        body = json.dumps(pb["steps"])
        assert start.get("module") == "alerts", pb["name"]
        inputs = [v.get("name") for v in (start.get("inputVariables") or [])]
        if pb["name"] in RECORD_DRIVEN:
            # Record-driven: no input prompt (a prompted trigger never lists in
            # a record's Execute menu), and the SOCaaS alert UUID comes from
            # the triggered alert's sourceId field.
            assert inputs == [], pb["name"] + ": should not prompt for inputs"
            assert start.get("requires_record") is True, pb["name"]
            assert "vars.input.records[0]['sourceId']" in body, \
                pb["name"] + ": never reads the alert's sourceId"
        elif pb["name"] in SETUP_INPUTS:
            # A setup playbook: no alert, its own inputs, all of them read.
            assert inputs == SETUP_INPUTS[pb["name"]], pb["name"] + ": inputs changed"
            for name in inputs:
                assert "vars.input.params.%s" % name in body, \
                    pb["name"] + ": input " + name + " is never read"
        else:
            assert "source_id" in inputs, pb["name"] + ": no source_id input (the SOCaaS alert UUID)"
            # connector steps reference the input through vars.input.params.<name>
            for name in inputs:
                assert "vars.input.params.%s" % name in body, \
                    pb["name"] + ": input " + name + " is never read"


def test_decision_conditions_are_boolean_expressions():
    # The platform rejects a non-boolean decision condition ("... is not
    # boolean, it is a str", live-verified): every `when` must be a
    # comparison, test or boolean operator, never a bare variable that
    # renders to a string.
    import re
    problems = []
    for pb in _use_case_playbooks():
        for step in pb["steps"]:
            if step.get("type") != "decision":
                continue
            for cond in step.get("conditions") or []:
                if cond.get("default"):
                    continue
                expr = (cond.get("when") or "").strip()
                inner = expr[2:-2].strip() if expr.startswith("{{") and expr.endswith("}}") else expr
                if not re.search(r"(==|!=|>=|<=|>|<|\bis\s|\bin\s|\band\b|\bor\b|\bnot\b)", inner):
                    problems.append("%s/%s: %s" % (pb["name"], step["name"], expr))
    assert not problems, "bare-variable decision conditions: " + ", ".join(problems)


def test_compiled_json_matches_the_yaml():
    doc = json.loads(JSON_PATH.read_text())["data"]
    coll = next(p for p in doc if p["name"].startswith("Sample - Fortinet FortiGuard SOCaaS"))
    compiled_names = sorted(w.get("name") for w in coll.get("workflows", []) if w.get("name", "").startswith("SOCaaS - "))
    yaml_names = sorted(pb["name"] for pb in _use_case_playbooks())
    assert compiled_names == yaml_names, "playbooks.json is stale; run make playbooks"
    steps_by_name = {}
    for w in coll["workflows"]:
        steps_by_name[w["name"]] = [s.get("name") for s in w.get("steps", [])]
    for pb in _use_case_playbooks():
        assert steps_by_name.get(pb["name"]) == [s["name"] for s in pb["steps"]], \
            pb["name"] + ": compiled steps differ from the YAML"


def test_no_step_references_an_unknown_connector_operation():
    # cyops_utilities is FSR's own utility connector: its operations are
    # compiled strictly against the warmed platform catalog by
    # playbooks/build.py, so info.json is not their source of truth here.
    # fortigatev2 steps (Respond on FortiGate) belong to that connector's
    # own info.json, not this one, so they are out of scope here too.
    SYSTEM_CONNECTOR_OPS = {"attach_indicators", "create_file_from_string",
                            "create_cyops_attachment"}
    ops = {o["operation"] for o in json.loads((REPO / "info.json").read_text())["operations"]}
    unknown = [step["operation"] for _, step in _connector_steps()
               if step.get("connector") in (None, "fortinet-socaas")
               and step["operation"] not in ops and step["operation"] not in SYSTEM_CONNECTOR_OPS]
    assert not unknown, "steps call operations missing from info.json: " + ", ".join(unknown)
    for _, step in _connector_steps():
        if step["operation"] in SYSTEM_CONNECTOR_OPS:
            assert step.get("connector") == "cyops_utilities", step["name"]
