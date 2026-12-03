"""A stateful loopback fake of the SOCaaS Portal API.

Real HTTP on 127.0.0.1: the FortiCloud OAuth token endpoint and the
socaasAPI/v1 resources, with in-memory alerts, comments, service requests,
reports and clients. The envelope, the wrapped POST bodies, the window filter
and the error semantics follow the FortiAPI SOCaaS spec and example queries:

* every success answers {"result": {"status": 0, "errorArr": [], "data": ...}}
* write endpoints read {"param": {"data": {...}}}
* application errors answer HTTP 200 with a non-zero result.status and a
  named error in errorArr (the FNDN error-codes page)
* the rate limit answers HTTP 500 with an HTML page (Maximum API Query Limit)
"""
from __future__ import annotations

import base64
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SAMPLE_PNG = base64.b64encode(
    b"\x89PNG\r\n\x1a\n" + b"fake-png-bytes" * 8).decode("ascii")

VALID_UPDATE_STATUSES = {
    "inprogress", "confirmed", "closed(duplicate)", "closed(falsepositive)",
    "closed(riskaccepted)", "closed(resolved)",
}


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class FakeSOCAAS:
    """Threaded loopback server with SOCaaS state. Start with ``with``."""

    def __init__(self, rate_limit_gets=1000, rate_limit_posts=1000):
        self.token = "fake-access-token-1"
        self.refresh_token = "fake-refresh-token-1"
        self.grants = []            # every token request body received
        self.refreshes = 0
        self.requests = []          # (method, path, query, body) tuples
        self.rate_limit_gets = rate_limit_gets
        self.rate_limit_posts = rate_limit_posts
        self._get_count = 0
        self._post_count = 0
        now = datetime.now(timezone.utc)
        created = now - timedelta(days=2)
        modified = now - timedelta(days=1)
        self.alerts = [
            {
                "uuid": "3a90b295-c110-4333-a361-469789cb5b16",
                "id": 43871,
                "name": "fake alert one",
                "severity": "High",
                "type": "Intrusion detection",
                "status": "Confirmed",
                "sla": "Met",
                "description": "<p>fake alert one body</p>",
                "closure_notes": "",
                "analysis_recommendation": "Review the endpoint.",
                "escalation_path": "email",
                "affected_endpoint": "host-a.example.invalid",
                "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910",
                "client_name": "fake-client@sample.invalid",
                "fc_account_id": 1692344,
                "fc_client_name": "",
                "created_date": _iso(created),
                "modified_date": _iso(modified),
                "self_fc_account_id": 1692344,
                "mssp_fc_account_id": 1692344,
            },
            {
                "uuid": "00000000-0000-4000-8000-00000000abcd",
                "id": 43872,
                "name": "fake alert two (old)",
                "severity": "Low",
                "type": "Policy violation",
                "status": "New",
                "sla": "Missed",
                "description": "fake alert two body",
                "closure_notes": "",
                "analysis_recommendation": "",
                "escalation_path": "portal",
                "affected_endpoint": "host-b.example.invalid",
                "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910",
                "client_name": "fake-client@sample.invalid",
                "fc_account_id": 1692344,
                "fc_client_name": "",
                # created well outside a recent window, for filter tests
                "created_date": "2020-01-01T00:00:00.000Z",
                "modified_date": "2020-01-01T00:00:00.000Z",
                "self_fc_account_id": 1692344,
                "mssp_fc_account_id": 1692344,
            },
        ]
        self.comments = {
            "3a90b295-c110-4333-a361-469789cb5b16": [
                {"content": "comment from the fake portal", "tag": "",
                 "create_user": "soc-analyst@fortinet.example",
                 "created_date": _iso(modified)},
            ],
        }
        self.service_requests = [
            {
                "uuid": "04ad3519-e1a2-438f-b2b5-1299ea32893c",
                "id": 161404,
                "portal_uuid": "04ad3519-e1a2-438f-b2b5-1299ea32893c",
                "fsr_uuid": "edb5985b-de79-4345-8c58-b6681e7ce60a",
                "name": "fake service request",
                "description": "fake notes",
                "notification": "user@sample.invalid",
                "status": "New",
                "type": "Whitelist Request",
                "closure_notes": "",
                "complete_date": "1970-01-01T00:00:00.000Z",
                "created_date": _iso(created),
                "modified_date": _iso(modified),
                "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910",
                "client_name": "fake-client@sample.invalid",
            },
        ]
        self.reports = [
            {
                "category": "SOCaaS - FortiClient Weekly Report",
                "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910",
                "client_name": "fake-client@sample.invalid",
                "file": {
                    "portal_uuid": "21a43aaa-5043-467c-b2db-641ad11adcd0",
                    "content_type": "application/pdf",
                    "filename": "report-fake.pdf",
                    "upload_date": _iso(modified),
                },
            },
        ]
        self.clients = [
            {
                "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910",
                "client_name": "fake-client@sample.invalid",
                "modify_date": _iso(modified),
            },
        ]
        self.attachments = {
            "2b3f59cf-5043-467c-b2db-641ad11adcd0": {
                "filename": "sample-evidence.png",
                "content_type": "image/png",
                "file_content": SAMPLE_PNG,
            },
        }
        self.report_files = {
            "21a43aaa-5043-467c-b2db-641ad11adcd0": {
                "filename": "report-fake.pdf",
                "content_type": "pdf",
                "file_content": base64.b64encode(b"%PDF-fake-report").decode("ascii"),
            },
        }
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    # -- lifecycle ----------------------------------------------------------

    @property
    def base(self):
        host, port = self._server.server_address
        return "http://{0}:{1}".format(host, port)

    def __enter__(self):
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_class())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()

    def _handler_class(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    return json.loads(raw) if raw else None
                except ValueError:
                    return {"_raw": raw.decode("utf-8", "replace")}

            def _reply(self, code, payload, content_type="application/json"):
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _envelope(self, data):
                self._reply(200, {"result": {"status": 0, "errorArr": [], "data": data}})

            def _error(self, code, name, http=200):
                self._reply(http, {"result": {
                    "status": 1 if http == 200 else 0,
                    "errorArr": [{"code": code, "name": name}], "data": None}})

            def _authorized(self):
                auth = self.headers.get("Authorization") or ""
                return auth == "Bearer " + fake.token

            def do_GET(self):
                with fake._lock:
                    fake._get_count += 1
                    if fake._get_count > fake.rate_limit_gets:
                        self._reply(500, RATE_LIMIT_HTML.encode(), "text/html")
                        return
                parsed = urlparse(self.path)
                path = parsed.path
                query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                with fake._lock:
                    fake.requests.append(("GET", path, query, None))
                if not self._authorized():
                    self._error(1000, "DependentAPIServiceIssue")
                    return
                m = re.fullmatch(r"/socaasAPI/v1/alert/client/([^/]+)", path)
                if path == "/socaasAPI/v1/alert":
                    data = list(fake._filter_alerts(query))
                    self._envelope(data)
                    return
                if m:
                    client_uuid = m.group(1)
                    data = [a for a in fake.alerts if a["client_uuid"] == client_uuid]
                    self._envelope(data)
                    return
                m = re.fullmatch(r"/socaasAPI/v1/alert/([^/]+)", path)
                if m:
                    alert = next((a for a in fake.alerts if a["uuid"] == m.group(1)), None)
                    if not alert:
                        self._error(1005, "RecordNotFound")
                        return
                    detail = dict(alert)
                    detail.update({
                        "detected_date": alert["created_date"],
                        "escalation_date": alert["modified_date"],
                        "events": [{"uuid": "evt-1", "type": "IPS"}],
                        "indicators": [{"value": "203.0.113.9", "type": "ip"}],
                        "assets": [{"name": "fake-asset"}],
                        "endpoints": [{"name": "fake-endpoint"}],
                        "event_users": [],
                        "forensic_analysis": [],
                        "attachments": [{
                            "portal_uuid": "cfae1dc1-1201-47e9-8100-e1e97ed9e4d2",
                            "created_date": alert["created_date"],
                            "file": dict(next(iter(fake.attachments.values()))),
                        }],
                        "alerts": [],
                    })
                    self._envelope(detail)
                    return
                if path == "/socaasAPI/v1/comment":
                    module = query.get("module")
                    uuid = query.get("uuid")
                    if not module or not uuid:
                        self._error(14, "InvalidRequest")
                        return
                    self._envelope(list(fake.comments.get(uuid, [])))
                    return
                if path == "/socaasAPI/v1/file":
                    module = query.get("module")
                    fpu = query.get("file-portal-uuid")
                    if module == "attachment":
                        data = fake.attachments.get(fpu)
                    elif module == "report":
                        data = fake.report_files.get(fpu)
                    else:
                        data = None
                    if data is None:
                        self._error(1005, "RecordNotFound")
                        return
                    self._envelope(data)
                    return
                if path == "/socaasAPI/v1/service-request":
                    self._envelope(list(fake.service_requests))
                    return
                m = re.fullmatch(r"/socaasAPI/v1/service-request/client/([^/]+)", path)
                if m:
                    data = [s for s in fake.service_requests if s["client_uuid"] == m.group(1)]
                    self._envelope(data)
                    return
                m = re.fullmatch(r"/socaasAPI/v1/service-request/([^/]+)", path)
                if m:
                    sr = next((s for s in fake.service_requests if s["uuid"] == m.group(1)), None)
                    if not sr:
                        self._error(1005, "RecordNotFound")
                        return
                    detail = dict(sr)
                    detail.update({
                        "created_user": "", "attachments": [],
                        "timeline": {"status": "", "onboarding_requested_on": "1970-01-01T00:00:00.000Z",
                                     "device_onboarding_on": "1970-01-01T00:00:00.000Z",
                                     "log_collection_on": "1970-01-01T00:00:00.000Z",
                                     "log_analysis_on": "1970-01-01T00:00:00.000Z",
                                     "onboarding_completed_on": "1970-01-01T00:00:00.000Z"},
                    })
                    self._envelope(detail)
                    return
                if path == "/socaasAPI/v1/report":
                    self._envelope(list(fake.reports))
                    return
                m = re.fullmatch(r"/socaasAPI/v1/report/client/([^/]+)", path)
                if m:
                    self._envelope(list(fake.reports))
                    return
                if path == "/socaasAPI/v1/client":
                    self._envelope(list(fake.clients))
                    return
                if path == "/socaasAPI/v1/mssp-onboarding-info":
                    self._envelope({
                        "country_soc_faz": [{"country": "United States", "soc_faz": "FortiAnalyzer Cloud"}],
                        "collector": [{"name": "fake-collector", "region": "us-east-1"}],
                        "existing_contact": [],
                    })
                    return
                self._error(14, "InvalidRequest")

            def do_POST(self):
                with fake._lock:
                    fake._post_count += 1
                    if fake._post_count > fake.rate_limit_posts:
                        self._reply(500, RATE_LIMIT_HTML.encode(), "text/html")
                        return
                parsed = urlparse(self.path)
                path = parsed.path
                body = self._body()
                with fake._lock:
                    fake.requests.append(("POST", path, {}, body))
                if path == "/api/v1/oauth/token/":
                    fake.grants.append(body or {})
                    if body.get("grant_type") == "refresh_token":
                        if body.get("refresh_token") != fake.refresh_token:
                            self._reply(400, {"error": "invalid_grant",
                                              "error_description": "Invalid refresh token given."})
                            return
                        fake.refreshes += 1
                        fake.token = "fake-access-token-{0}".format(fake.refreshes + 1)
                        self._reply(200, {"access_token": fake.token, "expires_in": 3600,
                                          "token_type": "Bearer", "scope": "read write",
                                          "refresh_token": fake.refresh_token,
                                          "message": "successfully authenticated", "status": "success"})
                        return
                    if body.get("username") == "api-user@sample.invalid" and \
                            body.get("password") == "fake-password" and \
                            body.get("client_id") == "socaas":
                        self._reply(200, {"access_token": fake.token, "expires_in": 3600,
                                          "token_type": "Bearer", "scope": "read write",
                                          "refresh_token": fake.refresh_token,
                                          "message": "successfully authenticated", "status": "success"})
                        return
                    self._reply(400, {"error": "invalid_grant",
                                      "error_description": "Invalid credentials given."})
                    return
                if not self._authorized():
                    self._error(1000, "DependentAPIServiceIssue")
                    return
                data = ((body or {}).get("param") or {}).get("data")
                m = re.fullmatch(r"/socaasAPI/v1/alert/([^/]+)", path)
                if m:
                    alert = next((a for a in fake.alerts if a["uuid"] == m.group(1)), None)
                    if not alert:
                        self._error(1005, "RecordNotFound")
                        return
                    if not isinstance(data, dict) or "status" not in data:
                        self._error(14, "InvalidRequest")
                        return
                    if data["status"] not in VALID_UPDATE_STATUSES:
                        self._error(14, "InvalidRequest")
                        return
                    if alert["status"].lower().startswith("closed"):
                        self._error(14, "InvalidRequest")
                        return
                    alert["status"] = data["status"]
                    if data.get("closure_notes"):
                        alert["closure_notes"] = data["closure_notes"]
                    alert["modified_date"] = _iso(datetime.now(timezone.utc))
                    self._envelope({"uuid": alert["uuid"], "status": alert["status"]})
                    return
                if path == "/socaasAPI/v1/comment":
                    if not isinstance(data, dict) or not data.get("content") \
                            or not data.get("related") or not data.get("related_uuid"):
                        self._error(14, "InvalidRequest")
                        return
                    now = _iso(datetime.now(timezone.utc))
                    comment = {"content": data["content"], "tag": data.get("tag", ""),
                               "create_user": "APIuser(93f11d7d-fef2-48ad-98d5-2917833a9133)",
                               "modify_user": "APIuser(93f11d7d-fef2-48ad-98d5-2917833a9133)",
                               "created_date": now, "modified_date": now}
                    fake.comments.setdefault(data["related_uuid"], []).append(comment)
                    self._envelope(comment)
                    return
                if path == "/socaasAPI/v1/service-request":
                    if not isinstance(data, dict) or not data.get("title") \
                            or not data.get("notification"):
                        self._error(14, "InvalidRequest")
                        return
                    now = _iso(datetime.now(timezone.utc))
                    sr = {
                        "uuid": "f00baa11-e1a2-438f-b2b5-1299ea32999a",
                        "id": 161405,
                        "portal_uuid": "f00baa11-e1a2-438f-b2b5-1299ea32999a",
                        "fsr_uuid": "00000000-0000-0000-0000-000000000000",
                        "name": data["title"],
                        "description": data.get("notes", ""),
                        "notification": data["notification"],
                        "status": "New",
                        "type": "Whitelist Request",
                        "closure_notes": "",
                        "complete_date": "1970-01-01T00:00:00.000Z",
                        "created_date": now,
                        "modified_date": now,
                        "client_uuid": "b25a02ee-8423-42ec-ae15-5ee29ffaf910",
                        "client_name": data.get("client_name", "fake-client@sample.invalid"),
                        "attachments": [
                            {"portal_uuid": "b2ca68c5-649c-486c-8c7a-642ac76861d7",
                             "file": {"portal_uuid": "00000000-0000-0000-0000-000000000000",
                                      "content_type": f.get("content_type"),
                                      "filename": f.get("filename"),
                                      "size": len(f.get("file_content", ""))}}
                            for f in (data.get("attachment_files") or [])
                        ],
                    }
                    fake.service_requests.append(sr)
                    self._envelope(sr)
                    return
                if path == "/socaasAPI/v1/mssp-customer-onboarding":
                    if not isinstance(data, dict) or not data.get("client_name"):
                        self._error(14, "InvalidRequest")
                        return
                    self._envelope({"client_name": data["client_name"], "status": "submitted"})
                    return
                self._error(14, "InvalidRequest")

        return Handler

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _filter_alerts(query):
        """The alert list filters on created_date_from/to (RFC3339). The
        handler calls it bound to the live instance."""
        fake = FakeSOCAAS._ALERTS_LOCK[0]
        frm = query.get("created_date_from")
        to = query.get("created_date_to")
        for alert in fake.alerts:
            created = datetime.strptime(alert["created_date"][:19], "%Y-%m-%dT%H:%M:%S") \
                .replace(tzinfo=timezone.utc)
            if frm:
                bound = datetime.strptime(frm[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                if created < bound:
                    continue
            if to:
                bound = datetime.strptime(to[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                if created > bound:
                    continue
            yield alert

    # the handler thread reads the live instance through this class-level slot
    _ALERTS_LOCK = [None]

    def alert_calls(self, method="GET"):
        return [r for r in self.requests if r[0] == method and "/alert" in r[1]
                and "/client/" not in r[1]]


RATE_LIMIT_HTML = (
    "<html><body><h1>Maximum API Query Limit Reached!</h1>"
    "<p>An HTTP 500 error can be the result of reaching the Maximum API Query Limit.</p></body></html>"
)

# patch the instance into the filter's class-level slot on enter
_orig_enter = FakeSOCAAS.__enter__


def _enter_with_hook(self):
    FakeSOCAAS._ALERTS_LOCK[0] = self
    return _orig_enter(self)


FakeSOCAAS.__enter__ = _enter_with_hook
