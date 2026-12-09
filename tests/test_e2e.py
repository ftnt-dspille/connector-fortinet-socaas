"""End-to-end over every operation: the platform's real entry point.

Each case drives FortiSOCaaS().execute(config, operation, params) - the class
the platform calls, including its input validation - through the loopback
SOCaaS fake over real HTTP (auth, envelope unwrap, wrapped POST bodies), and
validates the result against the operation's typed output model. The params
are the same shapes the playbooks send.
"""
import json
from pathlib import Path

import pytest

from conftest import ConnectorError
from typed import validate

REPO = Path(__file__).resolve().parents[1]
VERSION = json.loads((REPO / "info.json").read_text())["version"]

ALERT_UUID = "3a90b295-c110-4333-a361-469789cb5b16"
SR_UUID = "04ad3519-e1a2-438f-b2b5-1299ea32893c"
ATTACHMENT_FPU = "2b3f59cf-5043-467c-b2db-641ad11adcd0"
MISSING_FPU = "00000000-0000-4000-8000-00000000dead"

# operation -> (params, what to assert about the validated output beyond the model)
CASES = {
    "get_alert_list": ({}, lambda out: len(out) >= 1 and out[0].uuid),
    "get_alert_details": ({"alert_uuid": ALERT_UUID},
                          lambda out: out.uuid == ALERT_UUID and isinstance(out.events, list)),
    "update_alert_status": ({"alert_uuid": ALERT_UUID, "status": "confirmed",
                             "closure_notes": "looks benign"},
                            lambda out: out.status == "confirmed"),
    "get_comment_list": ({"module": "alerts", "uuid": ALERT_UUID}, lambda out: isinstance(out, list)),
    "create_comment": ({"module": "alerts", "uuid": ALERT_UUID, "content": "closing from FortiSOAR"},
                       lambda out: out.content == "closing from FortiSOAR"),
    "download_file": ({"module": "attachment", "file_portal_uuid": ATTACHMENT_FPU},
                      lambda out: out.file_content and out.filename),
    "download_files": ({"files": [ATTACHMENT_FPU, MISSING_FPU]},
                       lambda out: len(out) == 2 and out[0].ok and out[0].file_content
                       and not out[1].ok and "RecordNotFound" in (out[1].error or "")),
    "get_service_request_list": ({}, lambda out: isinstance(out, list)),
    "create_service_request": ({"title": "api-whitelistrequest", "type": "whitelistrequest",
                                "notification": "user@sample.invalid", "notes": "please whitelist"},
                               lambda out: out.status == "New" and out.name == "api-whitelistrequest"),
    "get_service_request_details": ({"uuid": SR_UUID}, lambda out: out.uuid == SR_UUID),
    "get_report_list": ({}, lambda out: out and out[0].file.filename),
    "get_client_list": ({}, lambda out: out and out[0].client_uuid),
    "get_onboarding_info": ({}, lambda out: out is not None),
    "create_onboarding_request": ({"payload": {"client_name": "client_1",
                                               "notification": "client1@fortinet.example",
                                               "notes": "fake note", "devices": []}},
                                  lambda out: out.status == "submitted"),
}

OPS = sorted(CASES)


@pytest.mark.parametrize("operation", OPS)
def test_execute_end_to_end(fake, config, operation):
    from socaas.connector import FortiSOCaaS

    params, extra = CASES[operation]
    inst = FortiSOCaaS()
    inst._info_json = {"name": "fortinet-socaas", "version": VERSION}
    raw = inst.execute(dict(config), operation, params)
    out = validate(operation, raw)
    assert extra(out), "model-valid but unexpected content for " + operation


@pytest.mark.parametrize("operation,bad_params,fragment", [
    ("get_alert_details", {"alert_uuid": "not-a-uuid"}, "alert_uuid"),
    ("update_alert_status", {"alert_uuid": ALERT_UUID, "status": "closed"}, "status"),
    ("get_comment_list", {"module": "bogus", "uuid": ALERT_UUID}, "module"),
    ("create_comment", {"module": "alerts", "uuid": ALERT_UUID}, "content"),
    ("download_file", {"module": "attachment"}, "file_portal_uuid"),
    ("download_files", {}, "files"),
    ("download_files", {"files": ["not-a-uuid"]}, "files"),
    ("create_service_request", {"title": "t", "type": "whitelistrequest"}, "notification"),
    ("create_onboarding_request", {"payload": {}}, "client_name"),
    ("get_alert_list", {"created_date_from": "yesterday"}, "created_date_from"),
])
def test_execute_rejects_bad_input_before_any_network_call(fake, config, operation, bad_params, fragment):
    from socaas.connector import FortiSOCaaS

    before = len(fake.requests)
    inst = FortiSOCaaS()
    inst._info_json = {"name": "fortinet-socaas", "version": VERSION}
    with pytest.raises(ConnectorError) as err:
        inst.execute(dict(config), operation, bad_params)
    assert fragment in str(err.value)
    assert len(fake.requests) == before, "the bad input reached the wire"


def test_execute_rejects_an_unknown_operation(fake, config):
    from socaas.connector import FortiSOCaaS

    inst = FortiSOCaaS()
    inst._info_json = {"name": "fortinet-socaas", "version": VERSION}
    with pytest.raises(ConnectorError, match="Unsupported Operation"):
        inst.execute(dict(config), "no_such_op", {})
