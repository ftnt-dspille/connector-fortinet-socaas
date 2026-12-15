"""Socket-free unit tests for three operations: mocked HTTP, no live calls.

Every other suite here drives the operations through the stateful loopback
SOCaaS fake (fake_socaas.py) - real HTTP, just pointed at itself. These tests
sit at the other end of the scale: the transport seam (the requests.request
call inside make_api_call) is replaced by a recorder that answers canned
responses, so the operation's request construction, envelope unwrapping and
error mapping run with no socket at all. An autouse fixture refuses any
attempt to open a TCP connection, so a regression back to real calls fails
loudly.

The operations below are the ones the loopback suites leave with untested
behavior in operations.py:
- get_service_request_list: the MSSP per-client endpoint path, and the
  ConnectorError pass-through and envelope/errorArr branches it shares
- get_report_list: the MSSP per-client endpoint path, plus the shared
  make_api_call transport-error mapping and non-JSON body handling
- download_files: the malformed-input guards and the per-file outcome rule
- get_alert_list, get_comment_list, download_file, create_service_request and
  get_onboarding_info: the ConnectorError pass-through (the `except ConnectorError:
  raise` arm) when make_api_call reports an HTTP error, plus the input guards
  of get_comment_list, download_file and create_service_request
"""
import json
import socket
import time
import types

import pytest
import requests

from conftest import REPO, call, call_raises

MOCKS = REPO / "fixtures" / "mocks"
SERVER = "https://socaas.example.invalid"  # reserved TLD; the stub never dials it
BASE = SERVER + "/socaasAPI/v1"
CLIENT_UUID = "b25a02ee-8423-42ec-ae15-5ee29ffaf910"
ATTACHMENT_FPU = "2b3f59cf-5043-467c-b2db-641ad11adcd0"
MISSING_FPU = "00000000-0000-4000-8000-00000000dead"


class _Response:
    """The slice of requests.Response that make_api_call touches."""

    def __init__(self, status=200, payload=None, text="", content_type="application/json"):
        if payload is not None:
            text = json.dumps(payload)
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": content_type}

    def json(self):
        return json.loads(self.text)


class Transport:
    """Stands in for requests.request: records every call and answers from a
    canned queue; an Exception entry simulates a transport failure."""

    def __init__(self, *canned):
        self.calls = []
        self._canned = list(canned)

    def __call__(self, method, url, headers=None, verify=None, params=None,
                 data=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": headers,
                           "verify": verify, "params": params, "data": data,
                           "timeout": timeout})
        answer = self._canned.pop(0)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, (dict, list)):  # a canned payload, not a response object
            answer = _Response(payload=answer)
        return answer

    def install(self, monkeypatch, ops):
        stub = types.ModuleType("stubbed_requests")
        stub.exceptions = requests.exceptions
        stub.request = self
        monkeypatch.setattr(ops, "requests", stub)
        return self


@pytest.fixture(autouse=True)
def no_socket(monkeypatch):
    """Fail loudly if anything under test tries a real connection: name
    resolution and TCP connects are the two doors a request can leave by."""
    def refuse(name):
        def _refuse(*args, **kwargs):
            raise AssertionError("no live calls in unit tests: tried {0}".format(name,))
        return _refuse

    monkeypatch.setattr(socket, "getaddrinfo", refuse("a name lookup"))
    monkeypatch.setattr(socket.socket, "connect", refuse("a connection"))


@pytest.fixture
def unit_config():
    """Connector configuration with a fresh token, so validate_token stays
    local; the server URL is a reserved-TLD stand-in."""
    return {
        "server": SERVER,
        "username": "unit-user",
        "password": "unit-test-password",
        "client_id": "socaas",
        "verify_ssl": False,
        "accessToken": "unit-test-access-token",
        "expiresOn": time.time() + 3600,
        "refreshToken": "unit-test-refresh-token",
    }


def mock_data(op):
    """The sanitized success fixture the repo already ships for the operation."""
    return json.loads((MOCKS / (op + ".json")).read_text())["data"]


def envelope(data=None, status=0, errors=None):
    result = {"status": status, "errorArr": errors or []}
    if data is not None:
        result["data"] = data
    return {"result": result}


# -- get_report_list -----------------------------------------------------------
# The loopback suites only call get_report_list bare, so its MSSP path and its
# error pass-through had no coverage; the transport mapping runs through it too.

def test_get_report_list_builds_the_list_read(ops, unit_config, monkeypatch):
    transport = Transport(envelope(mock_data("get_report_list"))).install(monkeypatch, ops)
    reports = call(ops, unit_config, "get_report_list", {})
    assert reports == mock_data("get_report_list")
    [sent] = transport.calls
    assert sent["method"] == "GET"
    assert sent["url"] == BASE + "/report"
    assert sent["headers"]["Authorization"] == "Bearer unit-test-access-token"
    assert sent["headers"]["Content-Type"] == "application/json"
    assert sent["data"] is None  # a GET carries no body
    assert sent["verify"] is False


def test_get_report_list_scopes_to_one_client_for_mssp(ops, unit_config, monkeypatch):
    transport = Transport(envelope(mock_data("get_report_list"))).install(monkeypatch, ops)
    reports = call(ops, unit_config, "get_report_list", {"client_uuid": CLIENT_UUID})
    assert reports and reports[0]["client_uuid"] == CLIENT_UUID
    assert transport.calls[-1]["url"] == "{0}/report/client/{1}".format(BASE, CLIENT_UUID)


def test_get_report_list_maps_an_http_error_to_a_connector_error(ops, unit_config, monkeypatch):
    Transport(_Response(404, text="no report here")).install(monkeypatch, ops)
    message = call_raises(ops, unit_config, "get_report_list", {}, match="Response 404")
    assert "Not Found" in message and "no report here" in message


def test_get_report_list_passes_non_json_and_empty_bodies_through(ops, unit_config, monkeypatch):
    transport = Transport(_Response(200, text="temporary maintenance"),
                          _Response(204, text="")).install(monkeypatch, ops)
    assert call(ops, unit_config, "get_report_list", {}) == "temporary maintenance"
    assert call(ops, unit_config, "get_report_list", {}) == {}
    assert len(transport.calls) == 2


@pytest.mark.parametrize("failure,fragment", [
    (requests.exceptions.SSLError("bad certificate"), "SSL certificate validation failed"),
    (requests.exceptions.ConnectTimeout("too slow"), "timed out while trying to connect"),
    (requests.exceptions.ReadTimeout("no data"), "did not send any data"),
    (requests.exceptions.ConnectionError("refused"), "Invalid endpoint or credentials"),
    (RuntimeError("surprise"), "surprise"),
])
def test_get_report_list_maps_transport_failures(ops, unit_config, monkeypatch,
                                                 failure, fragment):
    Transport(failure).install(monkeypatch, ops)
    call_raises(ops, unit_config, "get_report_list", {}, match=fragment)


# -- get_service_request_list --------------------------------------------------

def test_get_service_request_list_builds_the_list_read(ops, unit_config, monkeypatch):
    transport = Transport(envelope(mock_data("get_service_request_list"))).install(monkeypatch, ops)
    service_requests = call(ops, unit_config, "get_service_request_list", {})
    assert service_requests == mock_data("get_service_request_list")
    [sent] = transport.calls
    assert sent["method"] == "GET"
    assert sent["url"] == BASE + "/service-request"
    assert sent["headers"]["Authorization"] == "Bearer unit-test-access-token"


def test_get_service_request_list_scopes_to_one_client_for_mssp(ops, unit_config, monkeypatch):
    transport = Transport(envelope(mock_data("get_service_request_list"))).install(monkeypatch, ops)
    service_requests = call(ops, unit_config, "get_service_request_list",
                            {"client_uuid": CLIENT_UUID})
    assert service_requests and service_requests[0]["client_uuid"] == CLIENT_UUID
    assert transport.calls[-1]["url"] == "{0}/service-request/client/{1}".format(
        BASE, CLIENT_UUID)


def test_get_service_request_list_reraises_the_connector_error(ops, unit_config, monkeypatch):
    Transport(_Response(500, payload={"boom": True})).install(monkeypatch, ops)
    call_raises(ops, unit_config, "get_service_request_list", {},
                match="Response 500: Internal Server Error")


def test_get_service_request_list_reads_string_error_entries(ops, unit_config, monkeypatch):
    Transport(envelope(status=1, errors=["mystery failure"])).install(monkeypatch, ops)
    call_raises(ops, unit_config, "get_service_request_list", {},
                match="SOCaaS error on get service request list: mystery failure")


def test_get_service_request_list_passes_a_bare_response_through(ops, unit_config, monkeypatch):
    bare = [{"uuid": CLIENT_UUID}]  # not the {"result": ...} envelope shape
    Transport(_Response(200, payload=bare)).install(monkeypatch, ops)
    assert call(ops, unit_config, "get_service_request_list", {}) == bare


# -- download_files ------------------------------------------------------------

def test_download_files_returns_one_outcome_per_file(ops, unit_config, monkeypatch):
    missing = envelope(status=1, errors=[{"code": 1005, "name": "RecordNotFound"}])
    transport = Transport(envelope(mock_data("download_file")), missing).install(monkeypatch, ops)
    outcomes = call(ops, unit_config, "download_files",
                    {"files": [ATTACHMENT_FPU, MISSING_FPU]})
    assert [o["portal_uuid"] for o in outcomes] == [ATTACHMENT_FPU, MISSING_FPU]
    assert outcomes[0]["ok"] is True and outcomes[0]["filename"] == "sample-evidence.png"
    assert outcomes[1]["ok"] is False and "RecordNotFound" in outcomes[1]["error"]
    assert [c["url"] for c in transport.calls] == [BASE + "/file"] * 2
    assert [c["params"]["file-portal-uuid"] for c in transport.calls] == [
        ATTACHMENT_FPU, MISSING_FPU]


def test_download_files_takes_portal_uuid_objects_and_strips_whitespace(
        ops, unit_config, monkeypatch):
    transport = Transport(envelope(mock_data("download_file"))).install(monkeypatch, ops)
    outcomes = call(ops, unit_config, "download_files",
                    {"files": [{"portal_uuid": "  " + ATTACHMENT_FPU + "  "}]})
    assert outcomes[0]["ok"] is True and outcomes[0]["portal_uuid"] == ATTACHMENT_FPU
    assert transport.calls[0]["params"]["file-portal-uuid"] == ATTACHMENT_FPU


@pytest.mark.parametrize("files,fragment", [
    (5, "files must be a list of file portal UUIDs"),
    (True, "files must be a list of file portal UUIDs"),
    ([None], "every files entry must carry a portal_uuid"),
    ([{"portal_uuid": "   "}], "every files entry must carry a portal_uuid"),
    ([{"nope": 1}], "every files entry must carry a portal_uuid"),
])
def test_download_files_refuses_malformed_input_without_touching_the_wire(
        ops, unit_config, monkeypatch, files, fragment):
    transport = Transport().install(monkeypatch, ops)
    call_raises(ops, unit_config, "download_files", {"files": files}, match=fragment)
    assert transport.calls == []  # refused locally, none on the wire


# -- ConnectorError pass-through -----------------------------------------------
# make_api_call raises ConnectorError for an HTTP error status. Each operation
# must re-raise that unchanged rather than wrap it in the generic except arm.

PASS_THROUGH_CASES = [
    ("get_alert_list", {}),
    ("get_comment_list", {"module": "alerts", "uuid": CLIENT_UUID}),
    ("download_file", {"module": "attachment", "file_portal_uuid": ATTACHMENT_FPU}),
    ("create_service_request", {"title": "Unit title", "type": "newmonitoringrequest",
                                "notification": "unit@sample.invalid"}),
    ("get_onboarding_info", {}),
]


@pytest.mark.parametrize("operation,params", PASS_THROUGH_CASES,
                         ids=[case[0] for case in PASS_THROUGH_CASES])
def test_operation_reraises_an_http_error_as_its_own_connector_error(
        ops, unit_config, monkeypatch, operation, params):
    transport = Transport(_Response(500, payload={"boom": True})).install(monkeypatch, ops)
    message = call_raises(ops, unit_config, operation, params,
                          match="Response 500: Internal Server Error")
    assert "boom" in message
    assert len(transport.calls) == 1  # one attempt, no retry on the wire


@pytest.mark.parametrize("operation,params,fragment", [
    ("get_comment_list", {"module": "bogus", "uuid": CLIENT_UUID},
     "module must be one of: alerts, service_request"),
    ("download_file", {"module": "bogus", "file_portal_uuid": ATTACHMENT_FPU},
     "module must be one of: attachment, report"),
    ("create_service_request", {"title": "Unit title", "type": "newmonitoringrequest"},
     "title and notification are required"),
])
def test_operation_input_guards_refuse_before_the_wire(
        ops, unit_config, monkeypatch, operation, params, fragment):
    transport = Transport().install(monkeypatch, ops)
    call_raises(ops, unit_config, operation, params, match=fragment)
    assert transport.calls == []  # refused locally, none on the wire
