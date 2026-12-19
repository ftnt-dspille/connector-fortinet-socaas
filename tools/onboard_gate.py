#!/usr/bin/env python3
"""Put the objects Respond on FortiGate relies on onto one gate, through its fortigatev2 configuration.

Idempotent: each object is read first and created only when missing. What it makes (the guide's
"Onboard a gate" step 2):
  - a placeholder address (documentation range 192.0.2.254/32) so the address group is not empty
  - the address group FSR_Blocked_IPs: Block IP (Policy Based) adds each public IP here
  - the deny policy FSR_Deny_Blocked_IPs enforcing the group, moved above the other policies
  - the URL filter table 1 attached to the web filter profile named in the configuration (default "default"):
    Block URL adds each event-URL host there

Usage: python3 tools/onboard_gate.py --instance <alias> --config <fortigatev2 configuration name> [--profile default] [--srcintf port1] [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import sys

GROUP = "FSR_Blocked_IPs"
POLICY = "FSR_Deny_Blocked_IPs"
PLACEHOLDER = "FSR_Blocked_Placeholder"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--instance", required=True)
    ap.add_argument("--config", required=True, help="fortigatev2 configuration name (the gate's SOCaaS hostname)")
    ap.add_argument("--profile", default="default", help="web filter profile the URL filter table attaches to")
    ap.add_argument("--srcintf", default="port1", help="ingress interface of the deny policy")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    from pyfsr.instances import InstanceRegistry

    c = InstanceRegistry.load().client(a.instance)
    c.timeout = 180

    def call(method, endpoint, body=None):
        params = {"method": method, "endpoint": endpoint}
        if body is not None:
            params["request_body"] = body
        r = c.connectors.execute("fortigatev2", "execute_api_request", config=a.config, params=params, timeout=150)
        return getattr(r, "data", r)

    def exists(path, name):
        # policies are keyed by id, so find them by name with a filter; every other table is keyed by name
        endpoint = f"{path}?filter=name=={name}" if path.endswith("/policy") else f"{path}/{name}"
        d = call("GET", endpoint)
        return isinstance(d, dict) and d.get("status") == "success" and bool(d.get("results"))

    done = []

    def make(label, path, name, body):
        if exists(path, name):
            done.append(f"{label}: already there")
            return
        if a.dry_run:
            done.append(f"{label}: would create")
            return
        d = call("POST", path, body)
        ok = isinstance(d, dict) and d.get("status") == "success"
        done.append(f"{label}: created" if ok else f"{label}: FAILED {str(d)[:200]}")
        if not ok:
            raise SystemExit("\n".join(done))

    make("address", "/api/v2/cmdb/firewall/address", PLACEHOLDER,
         {"name": PLACEHOLDER, "subnet": "192.0.2.254 255.255.255.255", "comment": "documentation address; keeps the group non-empty"})
    make("address group", "/api/v2/cmdb/firewall/addrgrp", GROUP,
         {"name": GROUP, "member": [{"name": PLACEHOLDER}], "comment": "FortiSOC Respond on FortiGate: public IPs blocked by playbook"})
    first = None
    if not exists("/api/v2/cmdb/firewall/policy", POLICY) and not a.dry_run:
        order = call("GET", "/api/v2/cmdb/firewall/policy?format=policyid")
        ids = [p["policyid"] for p in (order.get("results") or [])]
        first = ids[0] if ids else None
    make("deny policy", "/api/v2/cmdb/firewall/policy", POLICY,
         {"name": POLICY, "srcintf": [{"name": a.srcintf}], "dstintf": [{"name": "any"}], "srcaddr": [{"name": "all"}],
          "dstaddr": [{"name": GROUP}], "action": "deny", "schedule": "always", "service": [{"name": "ALL"}],
          "logtraffic": "all", "status": "enable", "nat": "disable"})
    if first is not None and not a.dry_run:
        pol = call("GET", f"/api/v2/cmdb/firewall/policy?filter=name=={POLICY}&format=policyid")
        pid = (pol.get("results") or [{}])[0].get("policyid")
        if pid is not None and pid != first:
            call("PUT", f"/api/v2/cmdb/firewall/policy/{pid}?action=move&before={first}")
            done.append(f"deny policy: moved above policy {first}")
    make("url filter table", "/api/v2/cmdb/webfilter/urlfilter", "1",
         {"id": 1, "name": "FSR_Blocked_URLs", "comment": "FortiSOC Respond on FortiGate: URL hosts blocked by playbook"})
    prof = call("GET", f"/api/v2/cmdb/webfilter/profile/{a.profile}")
    cur = ((prof.get("results") or [{}])[0].get("web") or {}).get("urlfilter-table") if isinstance(prof, dict) else None
    if str(cur) != "1" and not a.dry_run:
        d = call("PUT", f"/api/v2/cmdb/webfilter/profile/{a.profile}", {"web": {"urlfilter-table": 1}})
        done.append("profile %s: urlfilter-table 1 %s" % (a.profile, "attached" if d.get("status") == "success" else "FAILED " + str(d)[:160]))
    else:
        done.append("profile %s: urlfilter-table %s" % (a.profile, "would attach" if a.dry_run else "already 1"))
    print("\n".join(done))
    return 0


if __name__ == "__main__":
    sys.exit(main())
