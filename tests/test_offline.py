"""Offline suite: every operation runs through the connector's own requests
path against the stateful loopback SOCaaS fake (real HTTP), and the outputs
validate against typed/models.py. The auth flows run against the fake's
FortiCloud token endpoint."""
import time

import pytest

from conftest import call, call_raises
from fake_socaas import RATE_LIMIT_HTML
from typed import OPERATION_MODELS, validate

ALERT_UUID = "3a90b295-c110-4333-a361-469789cb5b16"
OLD_ALERT_UUID = "00000000-0000-4000-8000-00000000abcd"
SR_UUID = "04ad3519-e1a2-438f-b2b5-1299ea32893c"


# -- contract ------------------------------------------------------------------

def test_every_operation_is_modeled_and_implemented(ops):
    assert set(OPERATION_MODELS) == set(ops.operations)


def test_info_json_lists_the_same_operations():
    import json
    from pathlib import Path
    info = json.loads((Path(__file__).resolve().parent.parent / "info.json").read_text())
    assert {o["operation"] for o in info["operations"]} == set(OPERATION_MODELS)


def test_info_version_has_release_notes_section():
    import json
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    info = json.loads((root / "info.json").read_text())
    notes = (root / "release_notes.md").read_text()
    assert info["version"] in notes


def test_no_en_or_em_dashes_in_tracked_sources():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for path in list(root.glob("*.py")) + list((root / "typed").glob("*.py")) + [root / "info.json"]:
        text = path.read_text(encoding="utf-8")
        assert chr(0x2013) not in text and chr(0x2014) not in text, path.name


# -- reads ---------------------------------------------------------------------

def test_get_alert_list_returns_envelope_data(fake, config, ops):
    data = call(ops, config, "get_alert_list", {})
    assert isinstance(data, list) and len(data) == 2
    for item in validate("get_alert_list", data):
        assert item.uuid
    sent = fake.alert_calls()[0]
    assert sent[1] == "/socaasAPI/v1/alert"


def test_get_alert_list_windows_on_created_date(fake, config, ops):
    data = call(ops, config, "get_alert_list", {
        "created_date_from": "2026-01-01T00:00:00Z",
        "created_date_to": "2026-01-01T00:00:00Z",
    })
    assert [a["uuid"] for a in data] == []  # both fake alerts are newer or older
    data = call(ops, config, "get_alert_list", {"created_date_from": "2020-06-01T00:00:00Z"})
    uuids = [a["uuid"] for a in data]
    assert ALERT_UUID in uuids and OLD_ALERT_UUID not in uuids


def test_get_alert_list_for_mssp_client_uses_client_path(fake, config, ops):
    data = call(ops, config, "get_alert_list", {
        "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910"})
    assert len(data) == 2
    assert fake.requests[-1][1] == "/socaasAPI/v1/alert/client/b25a02ee-8423-42ec-ae15-5ee29ffaf910"


def test_get_alert_details_returns_correlations(fake, config, ops):
    data = call(ops, config, "get_alert_details", {"alert_uuid": ALERT_UUID})
    detail = validate("get_alert_details", data)
    assert detail.uuid == ALERT_UUID
    assert detail.events and detail.attachments
    assert detail.attachments[0].file.filename == "sample-evidence.png"


def test_get_alert_details_record_not_found(fake, config, ops):
    message = call_raises(ops, config, "get_alert_details",
                          {"alert_uuid": "no-such-uuid"}, match="RecordNotFound")


def test_get_comment_list_filters_by_module(fake, config, ops):
    data = call(ops, config, "get_comment_list", {"module": "alerts", "uuid": ALERT_UUID})
    assert validate("get_comment_list", data)[0].content


def test_download_file_returns_base64(fake, config, ops):
    data = call(ops, config, "download_file",
                {"module": "attachment", "file_portal_uuid": "2b3f59cf-5043-467c-b2db-641ad11adcd0"})
    file = validate("download_file", data)
    assert file.filename == "sample-evidence.png"
    assert file.file_content  # base64 text


def test_get_client_list(fake, config, ops):
    data = call(ops, config, "get_client_list", {})
    client = validate("get_client_list", data)[0]
    assert client.client_uuid and client.client_name


def test_get_service_request_list_and_details(fake, config, ops):
    data = call(ops, config, "get_service_request_list", {})
    for item in validate("get_service_request_list", data):
        assert item.uuid
    detail = call(ops, config, "get_service_request_details", {"uuid": SR_UUID})
    assert validate("get_service_request_details", detail).uuid == SR_UUID


def test_get_report_list(fake, config, ops):
    data = call(ops, config, "get_report_list", {})
    report = validate("get_report_list", data)[0]
    assert report.file.filename == "report-fake.pdf"
    assert report.category.startswith("SOCaaS")


def test_get_onboarding_info(fake, config, ops):
    data = call(ops, config, "get_onboarding_info", {})
    assert data["country_soc_faz"]


# -- writes --------------------------------------------------------------------

def test_update_alert_status_sends_wrapped_body(fake, config, ops):
    result = call(ops, config, "update_alert_status",
                  {"alert_uuid": ALERT_UUID, "status": "confirmed", "closure_notes": "looks benign"})
    assert result["status"] == "confirmed"
    method, path, _, body = fake.requests[-1]
    assert (method, path) == ("POST", "/socaasAPI/v1/alert/" + ALERT_UUID)
    assert body == {"param": {"data": {"status": "confirmed", "closure_notes": "looks benign"}}}


def test_update_alert_status_rejects_unknown_status_locally(fake, config, ops):
    before = len(fake.requests)
    call_raises(ops, config, "update_alert_status",
                {"alert_uuid": ALERT_UUID, "status": "closed"}, match="status must be one of")
    assert len(fake.requests) == before  # nothing hit the wire


def test_update_alert_status_on_closed_alert_surfaces_invalid_request(fake, config, ops):
    call(ops, config, "update_alert_status", {"alert_uuid": ALERT_UUID, "status": "closed(resolved)"})
    call_raises(ops, config, "update_alert_status",
                {"alert_uuid": ALERT_UUID, "status": "inprogress"}, match="InvalidRequest")


def test_create_comment_wraps_and_persists(fake, config, ops):
    result = call(ops, config, "create_comment",
                  {"module": "alerts", "uuid": ALERT_UUID, "content": "closing from FortiSOAR"})
    assert result["create_user"].startswith("APIuser(")
    comments = call(ops, config, "get_comment_list", {"module": "alerts", "uuid": ALERT_UUID})
    assert comments[-1]["content"] == "closing from FortiSOAR"


def test_create_service_request(fake, config, ops):
    result = call(ops, config, "create_service_request", {
        "title": "api-whitelistrequest", "type": "whitelistrequest",
        "notification": "user@sample.invalid", "notes": "please whitelist"})
    sr = validate("create_service_request", result)
    assert sr.name == "api-whitelistrequest"
    assert sr.status == "New"


def test_create_onboarding_request_wraps_payload(fake, config, ops):
    payload = {"client_name": "client_1", "notification": "client1@fortinet.example",
               "notes": "fake note", "devices": []}
    result = call(ops, config, "create_onboarding_request", {"payload": payload})
    assert result["client_name"] == "client_1"
    assert fake.requests[-1][3] == {"param": {"data": payload}}


# -- auth ----------------------------------------------------------------------

def test_expired_token_refreshes_against_the_fake(fake, config, ops, monkeypatch):
    # the auth module imports the token URL by value; patch it there
    import socaas.socaas_api_auth as auth
    monkeypatch.setattr(auth, "FC_AUTH_TOKEN_URL", fake.base + "/api/v1/oauth/token/")
    config["expiresOn"] = time.time() - 10
    data = call(ops, config, "get_client_list", {})
    assert data
    assert fake.refreshes == 1
    grants = [g for g in fake.grants if g.get("grant_type") == "refresh_token"]
    assert grants and grants[0]["client_id"] == "socaas"


def test_health_check_uses_a_light_read(fake, config, ops):
    import socaas.socaas_api_auth as auth
    result = auth.check(dict(config), config["connector_info"])
    assert result is True
    assert any(r[1] == "/socaasAPI/v1/client" for r in fake.requests)


def test_missing_token_fails_fast(fake, config, ops):
    config.pop("accessToken")
    call_raises(ops, config, "get_client_list", {}, match="Unauthorized")


def test_bad_token_surfaces_the_error_envelope(fake, config, ops):
    config["accessToken"] = "not-the-real-token"
    call_raises(ops, config, "get_client_list", {}, match="DependentAPIServiceIssue")


# -- limits and errors ---------------------------------------------------------

def test_rate_limit_html_becomes_a_clear_connector_error(fake, config, ops):
    fake.rate_limit_gets = 0  # every GET is over the limit
    message = call_raises(ops, config, "get_client_list", {}, match="rate limit")
    assert "100 GET/minute" in message


def test_input_validation_requires_fields(fake, config, ops):
    call_raises(ops, config, "get_alert_details", {}, match="alert_uuid is required")
    call_raises(ops, config, "create_comment", {"module": "bogus", "uuid": ALERT_UUID,
                                                "content": "x"}, match="module must be one of")
    call_raises(ops, config, "download_file", {"module": "attachment"}, match="file_portal_uuid")
    call_raises(ops, config, "create_service_request",
                {"title": "t", "type": "nope", "notification": "x@y.invalid"},
                match="type must be one of")
