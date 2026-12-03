#!/usr/bin/env python3
"""Read-only live smoke of the connector's operations on one box.

Runs the light reads against the configured SOCaaS account and prints counts
and field vocabulary only - no record contents, no client names:

  get_alert_list   over the last 7 days, printing severity/status/type/SLA
                   vocabularies (the mapping inputs)
  get_client_list  MSSP accounts; a direct customer account may refuse it
  get_report_list  the SOC reports available for download

Write operations are never run here; use the playbooks for those.

Usage (through make): make smoke INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys
from datetime import datetime, timedelta, timezone


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--instance", required=True, help="pyfsr instance alias")
    parser.add_argument("--config", default=os.environ.get("LIVE_CONFIG") or "SOCaaS")
    parser.add_argument("--days", type=int, default=7)
    args = parser.parse_args()

    from pyfsr.instances import InstanceRegistry

    c = InstanceRegistry.load().client(args.instance)
    c.timeout = int(os.environ.get("FSR_TIMEOUT", "180"))
    connector = "fortinet-socaas"
    version = c.connectors.resolve_version(connector)

    def run(op: str, **params):
        out = c.connectors.execute(connector, op, version=version, config=args.config, params=params)
        status = str(getattr(out, "status", None) or "Success").lower()
        if status != "success":
            raise SystemExit("{0} refused: {1}".format(op, getattr(out, "message", None) or status))
        return getattr(out, "data", out)

    window_from = (datetime.now(timezone.utc) - timedelta(days=args.days)) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    alerts = run("get_alert_list", created_date_from=window_from) or []
    print(json.dumps({"op": "get_alert_list", "days": args.days, "count": len(alerts)}))
    for field in ("severity", "status", "type", "sla"):
        values = collections.Counter(str(a.get(field) or "<empty>") for a in alerts)
        print("  {0}: {1}".format(field, dict(values.most_common(12))))

    for op in ("get_client_list", "get_report_list"):
        try:
            data = run(op) or []
            print(json.dumps({"op": op, "count": len(data)}))
        except SystemExit as err:
            print(json.dumps({"op": op, "refused": str(err).strip()[:160]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
