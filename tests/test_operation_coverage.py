"""Coverage gate: every operation in info.json needs an input and an output model, a
sanitized success mock (fixtures/mocks/<op>.json) that validates against the output
model, an error mock (fixtures/mocks/errors/<op>.json) and at least one offline test
that calls it.

A new operation that lacks any of these fails this test, so the bar cannot silently slip.
Rebuild the mocks with `make mocks` after changing an operation, the fake or a model.
"""
from __future__ import annotations

import json
import re

from conftest import REPO
from typed import OPERATION_MODELS, validate

FIX = REPO / "fixtures" / "mocks"
ERRORS = FIX / "errors"
OPS = [o["operation"] for o in json.loads((REPO / "info.json").read_text())["operations"]]


def _test_text() -> str:
    parts = []
    for path in sorted((REPO / "tests").glob("test_*.py")):
        if path.name != "test_operation_coverage.py":
            parts.append(path.read_text())
    return "\n".join(parts)


def test_every_operation_has_an_input_and_output_model():
    missing = [op for op in OPS if op not in OPERATION_MODELS or None in OPERATION_MODELS[op]]
    assert not missing, "no input/output model for: " + ", ".join(missing)


def test_every_operation_has_a_success_mock_that_validates():
    problems = []
    for op in OPS:
        path = FIX / (op + ".json")
        if not path.exists():
            problems.append(op + ": no fixtures/mocks/%s.json" % op)
            continue
        rec = json.loads(path.read_text())
        if rec.get("ok") is not True:
            problems.append(op + ": success mock is not ok=true")
            continue
        try:
            validate(op, rec["data"])
        except Exception as error:  # pydantic ValidationError
            problems.append("%s: mock does not validate (%s)" % (op, str(error).splitlines()[0][:120]))
    assert not problems, "\n".join(problems)


def test_every_operation_has_an_error_mock():
    problems = []
    for op in OPS:
        path = ERRORS / (op + ".json")
        if not path.exists():
            problems.append(op + ": no fixtures/mocks/errors/%s.json" % op)
            continue
        rec = json.loads(path.read_text())
        if rec.get("ok") is not False:
            problems.append(op + ": error mock must have ok=false")
        if not rec.get("error"):
            problems.append(op + ": error mock has no error text")
    assert not problems, "\n".join(problems)


def test_every_operation_is_called_by_an_offline_test():
    text = _test_text()
    untested = [op for op in OPS
                if not re.search(r"[\"']%s[\"']" % op, text)]
    assert not untested, "no offline test calls: " + ", ".join(untested)


def test_every_error_mock_is_for_a_known_operation():
    # A file named <op>--<class> is an extra error class of that operation.
    stray = sorted(p.stem for p in ERRORS.glob("*.json") if p.stem.split("--")[0] not in OPS)
    assert not stray, "error mocks for unknown operations: " + ", ".join(stray)


def test_success_mocks_carry_no_live_provenance():
    """The mocks are sanitized by construction; this keeps it that way."""
    banned = ["10.", "192.168.", "172.", "Shelbyville", "Springfield", "Dunder",
              "FGVM", "fortisoar.example.com@"]  # no lab addresses or real client names
    problems = []
    for path in sorted(FIX.glob("*.json")):
        text = path.read_text()
        for needle in banned:
            if needle in text:
                problems.append("%s contains %r" % (path.name, needle))
    assert not problems, "\n".join(problems)
