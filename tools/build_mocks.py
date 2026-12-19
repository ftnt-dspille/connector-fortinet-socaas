#!/usr/bin/env python3
"""(Re)build fixtures/mocks: one sanitized success mock and one error mock per operation.

Every success mock is produced by running the real operation function against
tests/fake_socaas.py (the loopback fake) and validating the result against the
operation's typed output model, so the mocks always match what the connector
actually returns. Every error mock is produced by triggering a representative
failure through the same path (rate limit, record not found, invalid request)
and capturing the ConnectorError message a playbook would see.

Run after changing an operation, the fake, or a typed model:

    make mocks       # or: .venv/bin/python tools/build_mocks.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests"))
sys.path.insert(0, str(REPO))

# the conftest import performs the SDK stubbing and registers the socaas package
_spec = importlib.util.spec_from_file_location("socaas_conftest", REPO / "tests" / "conftest.py")
conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(conftest)

from fake_socaas import FakeSOCAAS  # noqa: E402
import socaas.operations as ops  # noqa: E402
import socaas.typed as typed  # noqa: E402

ALERT_UUID = "3a90b295-c110-4333-a361-469789cb5b16"
SR_UUID = "04ad3519-e1a2-438f-b2b5-1299ea32893c"

_version = json.loads((REPO / "info.json").read_text())["version"]
CONNECTOR_INFO = {"connector_name": "fortinet-socaas", "connector_version": _version}

SUCCESS_PARAMS = {
    "get_alert_list": {},
    "get_alert_records": {"enrich_limit": 150},
    "get_sync_data": {"alert_uuids": [ALERT_UUID]},
    "get_alert_details": {"alert_uuid": ALERT_UUID},
    "update_alert_status": {"alert_uuid": ALERT_UUID, "status": "confirmed", "closure_notes": "looks benign"},
    "get_comment_list": {"module": "alerts", "uuid": ALERT_UUID},
    "create_comment": {"module": "alerts", "uuid": ALERT_UUID, "content": "closing from FortiSOAR"},
    "download_file": {"module": "attachment", "file_portal_uuid": "2b3f59cf-5043-467c-b2db-641ad11adcd0"},
    "download_files": {"files": ["2b3f59cf-5043-467c-b2db-641ad11adcd0",
                                 "00000000-0000-4000-8000-00000000dead"]},
    "get_service_request_list": {},
    "create_service_request": {"title": "api-whitelistrequest", "type": "whitelistrequest",
                               "notification": "user@sample.invalid", "notes": "please whitelist"},
    "get_service_request_details": {"uuid": SR_UUID},
    "get_report_list": {},
    "get_client_list": {},
    "get_onboarding_info": {},
    "create_onboarding_request": {"payload": {"client_name": "client_1",
                                              "notification": "client1@fortinet.example",
                                              "notes": "fake note", "devices": []}},
}

# one representative failure per operation, through the same code path
def _rate_limit(setup):
    return setup in ("rate_limit_get", "rate_limit_post")


def mode_is_rate_limit(setup, kind):
    return setup == "rate_limit_" + kind


def _error_case(operation, fake, config):
    """Returns (params, setup) whose run raises the operation's representative error.

    setup is None (nothing to do first) or a callable(fake, config) run before
    the failing call, or the literal "rate_limit_get"/"rate_limit_post" (the
    fake is built with the matching counter exhausted)."""
    if operation == "get_alert_details":
        return {"alert_uuid": "00000000-0000-4000-8000-00000000ffff"}, None
    if operation == "get_service_request_details":
        return {"uuid": "00000000-0000-4000-8000-00000000ffff"}, None
    if operation == "get_comment_list":
        return {"module": "alerts", "uuid": ALERT_UUID}, "rate_limit_get"
    if operation == "download_file":
        return {"module": "attachment", "file_portal_uuid": "00000000-0000-4000-8000-00000000ffff"}, None
    if operation == "download_files":
        # per-file failures never raise (they are the point); the
        # representative error is the malformed-input guard
        return {"files": "not-a-list"}, None
    if operation == "update_alert_status":
        # a closed alert cannot be moved out of its closed state: close it first
        def setup(f, c):
            run_one(f, c, "update_alert_status",
                    {"alert_uuid": ALERT_UUID, "status": "closed(resolved)"})
        return {"alert_uuid": ALERT_UUID, "status": "inprogress"}, setup
    if operation == "create_service_request":
        return {"notification": "user@sample.invalid"}, None
    if operation == "create_onboarding_request":
        return {"payload": {"notes": "no client_name"}}, None
    if operation == "create_comment":
        return {"module": "alerts", "uuid": ALERT_UUID, "content": "x"}, "rate_limit_post"
    return {}, "rate_limit_get"  # the list operations: the rate-limit surface


def run_one(fake, config, operation, params):
    return ops.operations[operation](dict(config), params, CONNECTOR_INFO)


def main() -> int:
    out_dir = REPO / "fixtures" / "mocks"
    err_dir = out_dir / "errors"
    err_dir.mkdir(parents=True, exist_ok=True)

    with FakeSOCAAS() as fake:
        config = {
            "server": fake.base, "username": "api-user@sample.invalid", "password": "fake-password",
            "client_id": "socaas", "verify_ssl": False, "accessToken": fake.token,
            "expiresOn": conftest.time.time() + 3600, "refreshToken": fake.refresh_token,
            "config_id": "fake-config-id", "connector_info": CONNECTOR_INFO,
        }
        for operation, params in SUCCESS_PARAMS.items():
            data = run_one(fake, config, operation, params)
            typed.validate(operation, data)  # raises if the mock drifted from the model
            (out_dir / (operation + ".json")).write_text(
                json.dumps({"ok": True, "data": data}, indent=2, sort_keys=False) + "\n")
            print("wrote mocks/%s.json" % operation)

        for operation in SUCCESS_PARAMS:
            params, setup = _error_case(operation, None, None)
            with FakeSOCAAS(rate_limit_gets=0 if mode_is_rate_limit(setup, "get") else 1000,
                            rate_limit_posts=0 if mode_is_rate_limit(setup, "post") else 1000) as err_fake:
                err_config = dict(config)
                err_config["server"] = err_fake.base
                err_config["accessToken"] = err_fake.token
                err_config["refreshToken"] = err_fake.refresh_token
                if callable(setup):
                    setup(err_fake, err_config)
                try:
                    run_one(err_fake, err_config, operation, params)
                    raise SystemExit("error case for {0} did not raise".format(operation))
                except Exception as err:  # ConnectorError
                    message = str(err).split("\n")[0][:300]
                (err_dir / (operation + ".json")).write_text(
                    json.dumps({"ok": False, "error": message}, indent=2) + "\n")
                print("wrote mocks/errors/%s.json" % operation)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
