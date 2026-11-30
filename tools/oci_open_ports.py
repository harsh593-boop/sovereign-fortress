#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""B14: add Sovereign Fortress's ingress rules to an Oracle Cloud security list.

Oracle's default security list allows only TCP 22, so every VPN protocol fails until these
ports are open. This adds the missing rules with the OCI CLI (Oracle Cloud Shell has it set
up) and never removes or changes an existing rule. Dry run unless --apply.

  python3 tools/oci_open_ports.py --security-list <ocid> [--public-dns] [--public-doh] [--apply]
  python3 tools/oci_open_ports.py --instance <ocid> ...   (the list of the instance's subnet)

--public-dns / --public-doh match the server's FORTRESS_PUBLIC_DNS / FORTRESS_PUBLIC_DOH (F3).
The F6 backup route needs no rule of its own: the CDN relay arrives on TCP 443, which is always open.
The port list is read from server/configure-firewall.sh, so the two never disagree.
Network security groups (NSGs) are not handled: add the same rules there by hand.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

FIREWALL = pathlib.Path(__file__).resolve().parent.parent / "server" / "configure-firewall.sh"
PROTO = {"tcp": "6", "udp": "17"}
ANY = "0.0.0.0/0"
DESCRIPTION = "Sovereign Fortress"


def fortress_ports(public_dns: bool = False, public_doh: bool = False, text: str | None = None) -> dict[str, list[int]]:
    """The ports configure-firewall.sh opens on the WAN (SSH included)."""
    text = FIREWALL.read_text(encoding="utf-8") if text is None else text

    def array(name: str) -> list[int]:
        m = re.search(rf"^{name}=\(([\d ]+)\)", text, re.M)
        if not m:
            raise SystemExit(f"Cannot read {name} from {FIREWALL}")
        return [int(x) for x in m.group(1).split()]

    ports = {"tcp": [22] + array("TCP_PORTS"), "udp": array("UDP_PORTS")}
    for wanted, var in ((public_dns, "PUBLIC_DNS"), (public_doh, "PUBLIC_DOH")):
        m = re.search(rf'^\[\[ "\${var}" == "1" \]\] && \{{ TCP_PORTS\+=\((\d+)\); UDP_PORTS\+=\((\d+)\); \}}', text, re.M)
        if not m:
            raise SystemExit(f"Cannot read the {var} ports from {FIREWALL}")
        if wanted:
            ports["tcp"].append(int(m.group(1)))
            ports["udp"].append(int(m.group(2)))
    return ports


def _range(opts: dict, key: str) -> dict | None:
    return opts.get(key) or opts.get(re.sub(r"-(\w)", lambda m: m.group(1).upper(), key))


def covers(rule: dict, proto: str, port: int, source: str = ANY) -> bool:
    """True when an existing ingress rule already lets `proto/port` in from `source`."""
    if rule.get("source") not in (source, ANY):
        return False
    protocol = str(rule.get("protocol"))
    if protocol == "all":
        return True
    if protocol != PROTO[proto]:
        return False
    opts = rule.get(f"{proto}-options") or rule.get(f"{proto}Options") or {}
    src = _range(opts, "source-port-range")
    if src and (src.get("min"), src.get("max")) != (1, 65535):
        return False   # limited to some client source ports: does not open the service
    dst = _range(opts, "destination-port-range")
    return not dst or dst.get("min", 0) <= port <= dst.get("max", 0)


def misplaced(rules: list[dict], ports: dict[str, list[int]]) -> list[str]:
    """Rules that name a Fortress port in "Source Port Range" (a common console mistake)."""
    notes = []
    for rule in rules:
        for proto, wanted in ports.items():
            if str(rule.get("protocol")) != PROTO[proto]:
                continue
            opts = rule.get(f"{proto}-options") or rule.get(f"{proto}Options") or {}
            src = _range(opts, "source-port-range")
            if src and any(src.get("min", 0) <= p <= src.get("max", 0) for p in wanted) and (src.get("min"), src.get("max")) != (1, 65535):
                notes.append(f"{proto.upper()} source ports {src.get('min')}-{src.get('max')} (from {rule.get('source')}): "
                             "this puts the port in Source Port Range, which opens nothing; use Destination Port Range")
    return notes


def new_rule(proto: str, port: int, source: str = ANY) -> dict:
    """An ingress rule in the camelCase shape `oci ... --ingress-security-rules` expects."""
    return {"source": source, "sourceType": "CIDR_BLOCK", "protocol": PROTO[proto], "isStateless": False,
            "description": DESCRIPTION, f"{proto}Options": {"destinationPortRange": {"min": port, "max": port}}}


def camel(obj):
    """The CLI prints kebab-case keys but reads camelCase ones; convert the existing rules."""
    if isinstance(obj, dict):
        return {re.sub(r"-(\w)", lambda m: m.group(1).upper(), k): camel(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [camel(v) for v in obj]
    return obj


def plan(rules: list[dict], ports: dict[str, list[int]], source: str = ANY) -> list[dict]:
    return [new_rule(proto, port, source) for proto, wanted in ports.items() for port in wanted
            if not any(covers(r, proto, port, source) for r in rules)]


def oci(args: list[str]) -> dict:
    try:
        res = subprocess.run(["oci", *args], capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        raise SystemExit("The OCI CLI ('oci') is not installed here; Oracle Cloud Shell has it ready.") from None
    if res.returncode != 0:
        raise SystemExit(f"oci {' '.join(args[:3])} failed:\n{res.stderr.strip()}")
    return json.loads(res.stdout) if res.stdout.strip() else {}


def find_security_list(instance: str, run=oci) -> str:
    vnics = run(["compute", "instance", "list-vnics", "--instance-id", instance]).get("data") or []
    if not vnics:
        raise SystemExit("The instance has no VNIC")
    subnet = run(["network", "subnet", "get", "--subnet-id", vnics[0]["subnet-id"]])["data"]
    ids = subnet.get("security-list-ids") or []
    if len(ids) != 1:
        raise SystemExit("The subnet has %d security lists; pick one with --security-list:\n  %s" % (len(ids), "\n  ".join(ids)))
    return ids[0]


def main(argv: list[str] | None = None, run=oci) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    where = ap.add_mutually_exclusive_group(required=True)
    where.add_argument("--security-list", help="OCID of the security list to extend")
    where.add_argument("--instance", help="OCID of the Fortress instance (its subnet's only security list is used)")
    ap.add_argument("--public-dns", action="store_true", help="also DoT/DoQ 853 (F3)")
    ap.add_argument("--public-doh", action="store_true", help="also AdGuard DoH/HTTP3 8445 (F3)")
    ap.add_argument("--source", default=ANY, help="allowed source CIDR (default %(default)s)")
    ap.add_argument("--apply", action="store_true", help="write the rules (default: only show them)")
    a = ap.parse_args(argv)

    ports = fortress_ports(a.public_dns, a.public_doh)
    sl_id = a.security_list or find_security_list(a.instance, run)
    got = run(["network", "security-list", "get", "--security-list-id", sl_id])
    rules = got["data"].get("ingress-security-rules") or []
    for note in misplaced(rules, ports):
        print(f"WARNING: {note}")
    add = plan(rules, ports, a.source)
    need = ", ".join(f"{p.upper()} {' '.join(map(str, v))}" for p, v in ports.items())
    print(f"Fortress needs {need}")
    if not add:
        print("Every port is already open; nothing to do.")
        return 0
    for r in add:
        proto = "TCP" if r["protocol"] == "6" else "UDP"
        print(f"  add: {proto} {r[proto.lower() + 'Options']['destinationPortRange']['min']} from {r['source']}")
    if not a.apply:
        print("Dry run: nothing changed. Add --apply to write these rules.")
        return 0
    update = ["network", "security-list", "update", "--security-list-id", sl_id, "--force",
              "--ingress-security-rules", json.dumps(camel(rules) + add)]
    if got.get("etag"):
        update += ["--if-match", got["etag"]]   # refuse if someone changed the list meanwhile
    run(update)
    print(f"Added {len(add)} rule(s); existing rules unchanged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
