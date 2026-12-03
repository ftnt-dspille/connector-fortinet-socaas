#!/usr/bin/env python3
"""Run the connector's health check on one box, and print the result.

Usage (through make): make healthcheck INSTANCE=<alias> [LIVE_ENV=<envrun file>]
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

    from pyfsr.instances import InstanceRegistry

    c = InstanceRegistry.load().client(args.instance)
    c.timeout = int(os.environ.get("FSR_TIMEOUT", "180"))
    version = c.connectors.resolve_version("fortinet-socaas")
    result = c.connectors.healthcheck("fortinet-socaas", version=version, config=args.config)
    status = getattr(result, "status", None)
    message = getattr(result, "message", None)
    print(json.dumps({"connector": "fortinet-socaas", "version": version,
                      "config": args.config, "status": str(status), "message": message}))
    return 0 if str(status).lower() in ("success", "healthy", "ok", "available") else 1


if __name__ == "__main__":
    raise SystemExit(main())
