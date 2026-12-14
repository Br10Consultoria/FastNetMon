"""Offline lookup of a reviewed deterministic NETMAP mapping snapshot.
No router access, configuration writes or automatic mitigation.
"""
import argparse
import json
from datetime import datetime
from ipaddress import IPv4Network, IPv4Address
from pathlib import Path

MAX_RULES = 4096

def load_snapshot(path):
    p = Path(path)
    if p.stat().st_size > 2_000_000:
        raise ValueError("snapshot too large")
    obj = json.loads(p.read_text(encoding="utf-8"))
    if set(obj) != {"valid_from", "valid_until", "rules"}:
        raise ValueError("invalid snapshot fields")
    start, end = (parse_time(obj[k]) for k in ("valid_from", "valid_until"))
    if end <= start or not isinstance(obj["rules"], list) or not 1 <= len(obj["rules"]) <= MAX_RULES:
        raise ValueError("invalid snapshot period or rule count")
    rules = []
    for item in obj["rules"]:
        if set(item) != {"private", "public", "protocol", "first_port", "last_port"}:
            raise ValueError("invalid rule fields")
        a, b = IPv4Network(item["private"]), IPv4Network(item["public"])
        lo, hi = item["first_port"], item["last_port"]
        if (a.prefixlen != b.prefixlen or item["protocol"] not in ("tcp", "udp")
                or type(lo) is not int or type(hi) is not int or not 1 <= lo <= hi <= 65535):
            raise ValueError("unsupported mapping")
        rules.append((a, b, item["protocol"], lo, hi))
    return start, end, rules

def parse_time(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp requires timezone")
    return result

def lookup(snapshot, public, port, protocol, timestamp):
    start, end, rules = snapshot
    t = parse_time(timestamp)
    ip = IPv4Address(public)
    if type(port) is not int or not 1 <= port <= 65535 or protocol not in ("tcp", "udp"):
        raise ValueError("invalid transport tuple")
    if not start <= t < end:
        return {"state": "outside_validity", "candidates": []}
    matches = [str(IPv4Address(int(a.network_address) + int(ip) - int(b.network_address)))
               for a,b,proto,lo,hi in rules if proto == protocol and ip in b and lo <= port <= hi]
    # Even identical duplicate rules are treated as ambiguous until reviewed.
    return {"state": "candidate" if len(matches)==1 else "ambiguous" if matches else "unmapped",
            "candidates": sorted(set(matches))}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--snapshot", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--protocol", choices=("tcp","udp"), required=True)
    p.add_argument("--at", required=True)
    a = p.parse_args(argv)
    result = lookup(load_snapshot(a.snapshot), a.ip, a.port, a.protocol, a.at)
    print(json.dumps(result))
    return 0 if result["state"] == "candidate" else 2

if __name__ == "__main__":
    raise SystemExit(main())
