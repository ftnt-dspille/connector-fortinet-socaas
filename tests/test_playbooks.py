"""Playbook checks: every connector step's mock_result validates against the
operation's typed output model, the start steps deliver their inputs, and the
compiled JSON matches the YAML."""
import json
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from typed import validate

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


def test_two_use_case_playbooks():
    names = [pb["name"] for pb in _use_case_playbooks()]
    assert names == [
        "SOCaaS - Get Alert Details and Comments",
        "SOCaaS - Update Alert Status",
    ]


def test_every_connector_step_has_a_model_valid_mock_result():
    problems = []
    for pb_name, step in _connector_steps():
        op = step.get("operation")
        mock = step.get("mock_result")
        if mock is None:
            problems.append("%s/%s: no mock_result" % (pb_name, step["name"]))
            continue
        try:
            validate(op, mock)
        except (ValidationError, KeyError) as err:
            problems.append("%s/%s: mock_result does not validate against %s (%s)"
                            % (pb_name, step["name"], op, str(err).splitlines()[0][:160]))
    assert not problems, "\n".join(problems)


def test_start_steps_deliver_their_inputs():
    for pb in _use_case_playbooks():
        start = pb["steps"][0]
        assert start["type"] == "start", pb["name"]
        assert start.get("module") == "alerts", pb["name"]
        body = json.dumps(pb["steps"])
        inputs = [v.get("name") for v in (start.get("inputVariables") or [])]
        if pb["name"].endswith("Get Alert Details and Comments"):
            # Record-driven: no input prompt (a prompted trigger never lists in
            # a record's Execute menu), and the SOCaaS alert UUID comes from
            # the triggered alert's sourceId field.
            assert inputs == [], pb["name"] + ": should not prompt for inputs"
            assert "vars.input.records[0]['sourceId']" in body, \
                pb["name"] + ": never reads the alert's sourceId"
        else:
            assert "source_id" in inputs, pb["name"] + ": no source_id input (the SOCaaS alert UUID)"
            # connector steps reference the input through vars.input.params.<name>
            for name in inputs:
                assert "vars.input.params.%s" % name in body, \
                    pb["name"] + ": input " + name + " is never read"


def test_compiled_json_matches_the_yaml():
    doc = json.loads(JSON_PATH.read_text())["data"]
    coll = next(p for p in doc if p["name"].startswith("SOC Use Cases"))
    compiled_names = sorted(w.get("name") for w in coll.get("workflows", []))
    yaml_names = sorted(pb["name"] for pb in _use_case_playbooks())
    assert compiled_names == yaml_names, "playbooks.json is stale; run make playbooks"
    steps_by_name = {}
    for w in coll["workflows"]:
        steps_by_name[w["name"]] = [s.get("name") for s in w.get("steps", [])]
    for pb in _use_case_playbooks():
        assert steps_by_name.get(pb["name"]) == [s["name"] for s in pb["steps"]], \
            pb["name"] + ": compiled steps differ from the YAML"


def test_no_step_references_an_unknown_connector_operation():
    ops = {o["operation"] for o in json.loads((REPO / "info.json").read_text())["operations"]}
    unknown = [step["operation"] for _, step in _connector_steps() if step["operation"] not in ops]
    assert not unknown, "steps call operations missing from info.json: " + ", ".join(unknown)
