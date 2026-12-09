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
    ("download_files", {"files": ["u"]}),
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


def test_download_files_accepts_every_input_shape_the_engine_sends(fake, config, ops):
    # Live-verified on 8.0.1: the engine renders a list param as JSON TEXT, so
    # the model must parse a string - a List-typed annotation rejects it
    # before any validator could (that was the first live probe's failure).
    from conftest import call

    uuid = "2b3f59cf-5043-467c-b2db-641ad11adcd0"
    # the shape the playbook actually sends (jinja |toJSON)
    out = call(ops, config, "download_files", {"files": '["{0}"]'.format(uuid)})
    assert out[0]["ok"] is True and out[0]["portal_uuid"] == uuid
    # bare python list, and {portal_uuid} objects (what an attachment record is)
    out = call(ops, config, "download_files", {"files": [uuid]})
    assert out[0]["ok"] is True
    out = call(ops, config, "download_files", {"files": [{"portal_uuid": uuid}]})
    assert out[0]["ok"] is True
    # malformed shapes refused without touching the wire
    before = len(fake.requests)
    call_raises(ops, config, "download_files", {"files": "{not json"},
                match="JSON list")
    call_raises(ops, config, "download_files", {"files": "not-a-list"},
                match="list of file portal UUIDs")
    assert len(fake.requests) == before
    # the uuid shape is enforced by the typed layer the connector class runs
    # before every operation (that is the layer the live 400 came from)
    import pytest
    from pydantic import ValidationError
    from typed import validate_input
    with pytest.raises(ValidationError) as exc:
        validate_input("download_files", {"files": ["not-a-uuid"]})
    assert "files[0]" in str(exc.value)
