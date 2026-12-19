#!/usr/bin/env python3
"""Create or update the connector's configuration on one box, from the environment.

Environment (read at run time, never printed):
  PYFSR_INSTANCE      pyfsr instance alias of the FortiSOAR box (required)
  LIVE_CONFIG         configuration name (default "SOCaaS")
  LIVE_AGENT          bind the configuration to this agent (name or id) when the platform cannot reach FortiCloud
  SOCAAS_SERVER       API Server URL (default https://socaas.mss.fortinet.com)
  SOCAAS_API_USER     the FortiCloud API user ID (required)
  SOCAAS_PASSWORD     the API user's password (required)
  SOCAAS_CLIENT_ID    the FortiCloud service id (default "socaas")
  SOCAAS_VERIFY_SSL   "0" to skip certificate verification (default verified)
  SOCAAS_AUTH_BASE_URL  send the token request to this URL instead of the FortiCloud token service (a mock)
  LIVE_BIND           "0" to leave the use-case playbooks bound to their current configuration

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
    if os.environ.get("SOCAAS_AUTH_BASE_URL"):
        config["auth_base_url"] = os.environ["SOCAAS_AUTH_BASE_URL"]
    agent = os.environ.get("LIVE_AGENT") or None  # bind to an agent when the platform cannot reach FortiCloud
    config_id = os.environ.get("LIVE_CONFIG_ID") or None  # recreate a lost configuration under its old id
    # Pin the configuration to this checkout's version: left unset, it stays on whatever
    # version it was first saved under, and an upgraded playbook step then fails with
    # "Operation matching query does not exist".
    version = json.load(open(os.path.join(os.path.dirname(__file__), "..", "info.json")))["version"]
    if config_id:
        created = c.connectors.create_configuration(
            "fortinet-socaas", config, name=args.config, version=version, default=True, agent=agent, config_id=config_id,
            exist_ok=True)
    else:
        created = c.connectors.upsert_configuration(
            "fortinet-socaas", config, name=args.config, version=version, default=True, agent=agent)
    new_id = getattr(created, "config_id", None)
    bound = bind_playbooks(c, new_id, rebind_all=os.environ.get("REBIND_ALL") == "1") if (agent and new_id and os.environ.get("LIVE_BIND") != "0") else []
    print(json.dumps({"created": args.config, "config_id": new_id, "playbooks_bound": bound}))
    return 0


PACK_COLLECTION_PREFIX = "Sample - Fortinet FortiGuard SOCaaS"  # the platform names it "<prefix> - <version>" on install


def bind_playbooks(c, config_id: str, rebind_all: bool = False) -> list[str]:
    """Point the use-case playbooks' SOCaaS steps at an agent-bound configuration.

    A step with an empty configuration runs on the platform itself, which has no
    SOCaaS configuration when the only one lives on an agent ("INTEGRATION-12:
    Could not find a connector configuration"). The shipped playbooks leave the
    configuration empty, so an agent deployment binds them here. Idempotent.

    Outside the use-case collection (the Data Ingestion wizard's Fetch/Sync
    playbooks) only steps whose configuration is empty or no longer exists are
    rebound, so a step deliberately pointed at another live configuration stays
    (REBIND_ALL=1 moves those too: switching the whole pack to another portal).
    """
    bound = []
    packs = [col.uuid for col in c.workflow_collections.list() if col.name.startswith(PACK_COLLECTION_PREFIX)]
    live = {cfg.config_id for cfg in c.connectors.list_configurations(page_size=1000)}
    for wf in c.playbooks.list(limit=5000):
        # playbooks.list(collection=<name>) returns nothing on 8.0.1: match the collection IRI instead
        in_use_case = any(str(wf.collection or "").endswith(u) for u in packs) and wf.name.startswith("SOCaaS - ")
        try:
            steps = c.playbooks.get_definition(wf.uuid).to_dict()["steps"]
        except Exception:
            continue
        changed = 0
        for step in steps:
            arguments = step.get("arguments") or {}
            if arguments.get("connector") != "fortinet-socaas" or arguments.get("config") == config_id:
                continue
            if in_use_case or rebind_all or arguments.get("config") not in live:
                arguments["config"] = config_id
                changed += 1
        if changed:
            c.playbooks.update(wf.uuid, steps=steps)
            bound.append(wf.name)
    return bound


if __name__ == "__main__":
    raise SystemExit(main())
