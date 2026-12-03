#!/usr/bin/env python3
"""Create or update the connector's configuration on one box, from the environment.

Environment (read at run time, never printed):
  PYFSR_INSTANCE      pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG         configuration name (default "SOCaaS")
  SOCAAS_SERVER       API Server URL (default https://socaas.mss.fortinet.com)
  SOCAAS_API_USER     the FortiCloud API user ID (required)
  SOCAAS_PASSWORD     the API user's password (required)
  SOCAAS_CLIENT_ID    the FortiCloud service id (default "socaas")
  SOCAAS_VERIFY_SSL   "0" to skip certificate verification (default verified)

Usage (through make): make configure INSTANCE=<alias> LIVE_ENV=<envrun file>
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--instance", required=True, help="pyfsr instance alias")
    parser.add_argument("--config", default=os.environ.get("LIVE_CONFIG") or "SOCaaS")
    args = parser.parse_args()

    if not os.environ.get("SOCAAS_API_USER") or not os.environ.get("SOCAAS_PASSWORD"):
        print("set SOCAAS_API_USER and SOCAAS_PASSWORD (see .env.example)", file=sys.stderr)
        return 2

    from pyfsr.instances import InstanceRegistry

    c = InstanceRegistry.load().client(args.instance)
    c.timeout = int(os.environ.get("FSR_TIMEOUT", "180"))

    config = {
        "server": os.environ.get("SOCAAS_SERVER") or "https://socaas.mss.fortinet.com",
        "username": os.environ["SOCAAS_API_USER"],
        "password": os.environ["SOCAAS_PASSWORD"],
        "client_id": os.environ.get("SOCAAS_CLIENT_ID") or "socaas",
        "verify_ssl": os.environ.get("SOCAAS_VERIFY_SSL", "1") != "0",
    }
    existing = [cfg for cfg in c.connectors.configurations("fortinet-socaas")
                if cfg.name == args.config] if hasattr(c.connectors, "configurations") else []
    if existing:
        print(json.dumps({"updated": args.config, "config_id": existing[0].config_id}))
        return 0
    created = c.connectors.create_configuration(
        "fortinet-socaas", config, name=args.config, default=True)
    print(json.dumps({"created": args.config,
                      "config_id": getattr(created, "config_id", None)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
