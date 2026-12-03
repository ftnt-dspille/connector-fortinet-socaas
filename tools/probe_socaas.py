#!/usr/bin/env python3
"""Read-only live probe of the SOCaaS Portal API, driven by the connector's own auth.

Confirms the account works and settles the field vocabulary the mapping needs
before anything is installed on a box:

  1. OAuth token against customerapiauth.fortinet.com (password grant)
  2. Get Alert List over a short window (default: last 2 days), printing the
     distinct severity, status, type and SLA values it sees, and one alert's
     field names
  3. Get Client List (MSSP accounts; a direct customer account may refuse it)

Credentials come from the environment (or an envrun file through make); the
token and any record contents are never printed. With --capture, the raw
first alert (sanitized: uuids, ids, client names and emails replaced) is
written to a JSON file for the offline tests' fixtures.

Environment:
  SOCAAS_API_USER    the FortiCloud API user ID (required)
  SOCAAS_PASSWORD    the API user's password (required)
  SOCAAS_CLIENT_ID   the FortiCloud service id (default "socaas")
  SOCAAS_SERVER      API base (default https://socaas.mss.fortinet.com)

Usage: make probe LIVE_ENV=.env.socaas [DAYS=2] [--capture FILE]
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = __file__.rsplit("/tools/", 1)[0] if "/tools/" in __file__ else "."
sys.path.insert(0, REPO)


def token() -> str:
    import requests

    import socaas.constants as constants

    url = os.environ.get("SOCAAS_AUTH_URL") or constants.FC_AUTH_TOKEN_URL
    resp = requests.post(url, json={
        "username": os.environ["SOCAAS_API_USER"],
        "password": os.environ["SOCAAS_PASSWORD"],
        "client_id": os.environ.get("SOCAAS_CLIENT_ID") or "socaas",
        "grant_type": "password",
    }, timeout=60)
    if resp.status_code != 200:
        raise SystemExit("token request answered {0}: {1}".format(resp.status_code, resp.text[:200]))
    body = resp.json()
    print("token ok (expires_in {0}s)".format(body.get("expires_in")))
    return body["access_token"]


def get(base: str, token_value: str, path: str, params=None):
    import requests

    resp = requests.get(base.rstrip("/") + path, headers={
        "Authorization": "Bearer " + token_value}, params=params or {}, timeout=120)
    if resp.status_code != 200:
        raise SystemExit("{0} answered {1}: {2}".format(path, resp.status_code, resp.text[:200]))
    body = resp.json()
    result = body.get("result") or {}
    if result.get("status") != 0 or result.get("errorArr"):
        raise SystemExit("{0} error envelope: {1}".format(path, json.dumps(result.get("errorArr"))))
    return result.get("data")


def sanitize(record: dict) -> dict:
    """Replace identifying values so a capture can sit in a public repo."""
    out = json.loads(json.dumps(record))
    client_uuid = out.get("client_uuid")
    mapping = {
        out.get("uuid"): "00000000-0000-4000-8000-000000000001",
        str(out.get("id")): "40001",
        client_uuid: "00000000-0000-4000-8000-0000000000aa",
    }
    text = json.dumps(out)
    for old, new in mapping.items():
        if old:
            text = text.replace(json.dumps(old), json.dumps(new))
    out = json.loads(text)
    for key in ("client_name", "fc_client_name"):
        if out.get(key):
            out[key] = "sample-client@sample.invalid"
    for key in ("fc_account_id", "self_fc_account_id", "mssp_fc_account_id"):
        if out.get(key):
            out[key] = 100001
    if out.get("affected_endpoint"):
        out["affected_endpoint"] = "sample-host.sample.invalid"
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--days", type=int, default=2, help="window size for the alert list")
    parser.add_argument("--capture", default=None, help="write a sanitized alert fixture here")
    args = parser.parse_args()

    if not os.environ.get("SOCAAS_API_USER") or not os.environ.get("SOCAAS_PASSWORD"):
        print("set SOCAAS_API_USER and SOCAAS_PASSWORD (see .env.example)", file=sys.stderr)
        return 2

    base = os.environ.get("SOCAAS_SERVER") or "https://socaas.mss.fortinet.com"
    token_value = token()

    window_from = (datetime.now(timezone.utc) - timedelta(days=args.days)) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts = get(base, token_value, "/socaasAPI/v1/alert",
                 params={"created_date_from": window_from}) or []
    print("alerts in the last {0} days: {1}".format(args.days, len(alerts)))
    for field in ("severity", "status", "type", "sla", "escalation_path"):
        values = collections.Counter(str(a.get(field) or "<empty>") for a in alerts)
        print("  {0}: {1}".format(field, dict(values.most_common(12))))
    if alerts:
        print("alert fields: {0}".format(sorted(alerts[0].keys())))
        if args.capture:
            Path(args.capture).parent.mkdir(parents=True, exist_ok=True)
            Path(args.capture).write_text(json.dumps(sanitize(alerts[0]), indent=2))
            print("captured a sanitized alert to {0}".format(args.capture))

    try:
        clients = get(base, token_value, "/socaasAPI/v1/client") or []
        print("mssp clients: {0}".format(len(clients)))
    except SystemExit as err:
        print("mssp clients: refused ({0})".format(str(err).strip()[:120]))

    try:
        reports = get(base, token_value, "/socaasAPI/v1/report") or []
        print("reports: {0}".format(len(reports)))
    except SystemExit as err:
        print("reports: refused ({0})".format(str(err).strip()[:120]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
