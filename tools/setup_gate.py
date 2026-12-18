#!/usr/bin/env python3
"""Create or update the fortigatev2 configuration that Respond on FortiGate uses for one gate.

The playbook resolves the gate from the alert itself: the SOCaaS asset that carries a device serial
names the device, and the fortigatev2 configuration named exactly after that hostname runs the block.
Onboarding a gate is therefore one configuration with the right name, bound to an agent that can
reach the gate.

Environment (read at run time, never printed):
  PYFSR_INSTANCE   pyfsr instance alias of the FortiSOAR box (or --instance)
  FG_ADDRESS       the gate's management address, as the agent reaches it
  FG_API_KEY       a REST API administrator key for the gate
  FG_PORT          (default 443)   FG_VDOM (default root)   FG_VERIFY_SSL ("0" skips certificate checks)
  FG_URL_BLOCK_POLICY / FG_APP_BLOCK_POLICY  optional web-filter / application-control profile names
  LIVE_AGENT       agent name or id the configuration is bound to (required: the box cannot reach the gate)

Usage (through make): make gate INSTANCE=<alias> GATE=<SOCaaS hostname> GATE_ENV=<envrun file>
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--instance", default=os.environ.get("PYFSR_INSTANCE"), help="pyfsr instance alias")
    parser.add_argument("--gate", required=True, help="the gate's hostname exactly as SOCaaS shows it (the configuration name)")
    args = parser.parse_args()

    if not args.instance or not os.environ.get("FG_ADDRESS") or not os.environ.get("FG_API_KEY"):
        print("set --instance (or PYFSR_INSTANCE), FG_ADDRESS and FG_API_KEY", file=sys.stderr)
        return 2
    agent = os.environ.get("LIVE_AGENT")
    if not agent:
        print("set LIVE_AGENT: the platform cannot reach a customer gate, an agent can", file=sys.stderr)
        return 2

    from pyfsr.instances import InstanceRegistry

    c = InstanceRegistry.load().client(args.instance)
    c.timeout = int(os.environ.get("FSR_TIMEOUT", "180"))
    config = {
        "address": os.environ["FG_ADDRESS"],
        "port": int(os.environ.get("FG_PORT") or 443),
        "vdom": os.environ.get("FG_VDOM") or "root",
        "api_key": os.environ["FG_API_KEY"],
        "verify_ssl": os.environ.get("FG_VERIFY_SSL", "1") != "0",
        "url_block_policy": os.environ.get("FG_URL_BLOCK_POLICY", ""),
        "app_block_policy": os.environ.get("FG_APP_BLOCK_POLICY", ""),
    }
    created = c.connectors.upsert_configuration("fortigatev2", config, name=args.gate, default=False, agent=agent)
    health = c.connectors.healthcheck("fortigatev2", config=args.gate)
    print(json.dumps({"gate": args.gate, "config_id": getattr(created, "config_id", None),
                      "health": health.status, "message": health.message}))
    if health.status != "Available":
        print("the configuration saved but its health check is not Available: check FG_ADDRESS, FG_PORT, "
              "the key, and that the agent reaches the gate", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
