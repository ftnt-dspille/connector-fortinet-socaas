"""Parametrized guards: every operation's validation and error re-wrap."""
import pytest

from conftest import call_raises

ALERT_UUID = "3a90b295-c110-4333-a361-469789cb5b16"


# every operation: a generic exception inside becomes a ConnectorError, so a
# bug surfaces as a connector error instead of crashing the worker
GENERIC_FAILURE_OPS = [
    ("get_alert_list", {}),
    ("get_alert_details", {"alert_uuid": ALERT_UUID}),
    ("update_alert_status", {"alert_uuid": ALERT_UUID, "status": "confirmed"}),
    ("get_comment_list", {"module": "alerts", "uuid": ALERT_UUID}),
    ("create_comment", {"module": "alerts", "uuid": ALERT_UUID, "content": "x"}),
    ("download_file", {"module": "attachment", "file_portal_uuid": "u"}),
    ("get_service_request_list", {}),
    ("create_service_request", {"title": "t", "type": "others", "notification": "x@y.invalid"}),
    ("get_service_request_details", {"uuid": ALERT_UUID}),
    ("get_report_list", {}),
    ("get_client_list", {}),
    ("get_onboarding_info", {}),
    ("create_onboarding_request", {"payload": {"client_name": "c"}}),
]


@pytest.mark.parametrize("operation,params", GENERIC_FAILURE_OPS)
def test_a_generic_exception_becomes_a_connector_error(fake, config, ops, monkeypatch,
                                                       operation, params):
    from connectors.core.connector import ConnectorError

    def boom(*args, **kwargs):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(ops.make_api_call, "__wrapped__", boom, raising=False)
    # patch the name the operations module actually calls
    monkeypatch.setattr(ops, "make_api_call", boom)
    try:
        call_raises(ops, config, operation, params, match="simulated failure")
    finally:
        monkeypatch.undo()


def test_validation_guards_without_network(fake, config, ops):
    before = len(fake.requests)
    call_raises(ops, config, "update_alert_status", {"status": "confirmed"}, match="alert_uuid")
    call_raises(ops, config, "get_comment_list", {"module": "alerts"}, match="uuid is required")
    call_raises(ops, config, "create_comment", {"module": "alerts", "uuid": ALERT_UUID},
                match="uuid and content are required")
    call_raises(ops, config, "create_comment", {"module": "bogus", "uuid": ALERT_UUID,
                                                "content": "x"}, match="module must be one of")
    call_raises(ops, config, "get_service_request_details", {}, match="uuid is required")
    call_raises(ops, config, "create_onboarding_request", {}, match="payload is required")
    call_raises(ops, config, "create_onboarding_request", {"payload": "not json"},
                match="payload must be a JSON object or a JSON string")
    call_raises(ops, config, "create_onboarding_request", {"payload": [1, 2]},
                match="payload must be a JSON object")
    assert len(fake.requests) == before  # all refused locally, none on the wire
