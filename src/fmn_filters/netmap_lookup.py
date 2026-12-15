"""Offline lookup of a reviewed deterministic NETMAP mapping snapshot.
No router access, configuration writes or automatic mitigation.
"""
import argparse
import json
import shlex
import re
import sys
import os
import tempfile
import time
from datetime import datetime,timezone
from ipaddress import IPv4Network, IPv4Address
from pathlib import Path

MAX_RULES = 4096
# Internal exclusive upper bound for an explicitly indefinite snapshot.
FOREVER = datetime(9999,12,31,tzinfo=timezone.utc)

def load_snapshot(path):
    p = Path(path)
    if p.stat().st_size > 2_000_000:
        raise ValueError("snapshot too large")
    obj = json.loads(p.read_text(encoding="utf-8"))
    return decode_snapshot(obj)

def decode_snapshot(obj):
    if not isinstance(obj,dict) or set(obj) != {"valid_from", "valid_until", "rules"}:
        raise ValueError("invalid snapshot fields")
    start=parse_time(obj["valid_from"])
    end=FOREVER if obj["valid_until"] is None else parse_time(obj["valid_until"])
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

def import_export(path, valid_from, valid_until):
    """Import only simple, reachable NETMAP branches from /ip firewall nat export.
    This is a candidate snapshot, not a RouterOS rule simulator. Review exclusions,
    earlier NAT rules, routing and validity before use.
    """
    p = Path(path)
    if p.stat().st_size > 2_000_000:
        raise ValueError("export too large")
    return import_text(p.read_text(encoding="utf-8"),valid_from,valid_until)

def import_text(text,valid_from,valid_until=None):
    if len(text.encode("utf-8"))>2_000_000:
        raise ValueError("export too large")
    if (FOREVER if valid_until is None else parse_time(valid_until)) <= parse_time(valid_from):
        raise ValueError("invalid validity interval")
    raw = re.sub(r"\\\r?\n\s*", "", text)
    section = False
    chains = {}
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("/"):
            section = line == "/ip firewall nat"
            continue
        if not section or not line.startswith("add "):
            continue
        tokens = shlex.split(line, comments=False)[1:]
        if any("=" not in t for t in tokens):
            raise ValueError("unsupported export syntax")
        rule = dict(t.split("=", 1) for t in tokens)
        if rule.get("disabled") in ("yes", "true"):
            continue
        chains.setdefault(rule.get("chain", ""), []).append(rule)
    out = []
    def walk(chain, parent, stack):
        if chain in stack or len(stack) >= 16:
            raise ValueError("recursive or excessive NAT jumps")
        for rule in chains.get(chain, []):
            action = rule.get("action")
            if action not in ("jump", "netmap"):
                continue
            if action == "netmap" and rule.get("protocol") not in ("tcp", "udp"):
                continue
            allowed = {"action","chain","src-address","comment","disabled"}
            allowed |= {"jump-target"} if action == "jump" else {"protocol","to-addresses","to-ports"}
            if set(rule) - allowed or "src-address" not in rule:
                raise ValueError("unsupported conditional NETMAP/jump")
            net = IPv4Network(rule["src-address"])
            if parent is not None:
                if not net.overlaps(parent):
                    continue
                if not net.subnet_of(parent):
                    raise ValueError("partial parent match")
            if action == "jump":
                walk(rule["jump-target"], net, stack + (chain,))
                continue
            pub = IPv4Network(rule["to-addresses"])
            ports = rule["to-ports"].split("-")
            if len(ports) not in (1,2):
                raise ValueError("unsupported port range")
            lo, hi = int(ports[0]), int(ports[-1])
            if net.prefixlen != pub.prefixlen or not 1 <= lo <= hi <= 65535:
                raise ValueError("unsupported NETMAP range")
            out.append(dict(private=str(net),public=str(pub),protocol=rule["protocol"],first_port=lo,last_port=hi))
            if len(out)>MAX_RULES:
                raise ValueError("too many rules")
    walk("srcnat", None, ())
    if not out:
        raise ValueError("no supported reachable NETMAP rules")
    return dict(valid_from=valid_from,valid_until=valid_until,rules=out)

def annotate_report(report, snapshot, signals_only=False):
    """Restricted evidence, never mutate public/DB report."""
    if report["interface"]["role"] != "post_nat":
        return []
    result=[]
    for origin in report.get("rank",[]):
        if origin["category"]!="CGNAT compartilhado" or (signals_only and not origin.get("signals")):
            continue
        for e in origin.get("port_evidence",[]):
            first=lookup(snapshot,origin["src"],e["src_port"],origin["protocol"],e["first_utc"])
            last=lookup(snapshot,origin["src"],e["src_port"],origin["protocol"],e["last_utc"])
            candidate=first if first==last else {"state":"outside_validity","candidates":[]}
            result.append(dict(public_ip=origin["src"],protocol=origin["protocol"],
                               signals=origin.get("signals",[]),**e,netmap_candidate=candidate))
    return result

def prune_archive(directory,now=None):
    now=time.time() if now is None else now
    files=sorted((p for p in directory.glob("netmap-*.json") if not p.is_symlink() and p.is_file()),
                 key=lambda p:p.stat().st_mtime,reverse=True)
    for i,p in enumerate(files):
        if i>=300 or now-p.stat().st_mtime>7*86400: p.unlink()

def archive_report(report,snapshot,directory,now=None):
    """Keep bounded local evidence only; callers opt in and provision a private directory."""
    directory=Path(directory)
    if directory.is_symlink() or not directory.is_dir() or directory.stat().st_mode & 0o077:
        raise ValueError("NETMAP evidence directory must be private (0700)")
    prune_archive(directory,now)
    if report.get("state")!="observed":
        return 0
    rows=annotate_report(report,snapshot,signals_only=True)
    if not rows:
        return 0
    end=datetime.fromisoformat(report["end"])
    name="netmap-%s-%d.json"%(end.strftime("%Y%m%d%H%M"),int(report["interface"]["index"]))
    body=json.dumps(dict(end=report["end"],interface=report["interface"],evidence=rows,
                         ranking_limited=report.get("limited",False)),ensure_ascii=False,allow_nan=False)
    if len(body.encode())>2_000_000:
        raise ValueError("NETMAP evidence too large")
    fd,tmp=tempfile.mkstemp(dir=directory,prefix=".netmap-")
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            f.write(body)
        os.replace(tmp,directory/name)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    prune_archive(directory,now)
    return len(rows)

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--snapshot")
    p.add_argument("--import-export")
    p.add_argument("--valid-from")
    p.add_argument("--valid-until")
    p.add_argument("--ip")
    p.add_argument("--port", type=int)
    p.add_argument("--protocol", choices=("tcp","udp"))
    p.add_argument("--at")
    a = p.parse_args(argv)
    if a.import_export:
        if not a.valid_from or a.snapshot:
            p.error("import requires --valid-from; omit --valid-until for indefinite validity")
        print("Review active rule order and exclusions before using this candidate snapshot.", file=sys.stderr)
        print(json.dumps(import_export(a.import_export,a.valid_from,a.valid_until),indent=2))
        return 0
    if not all((a.snapshot,a.ip,a.port,a.protocol,a.at)):
        p.error("lookup requires snapshot, ip, port, protocol and timestamp")
    result = lookup(load_snapshot(a.snapshot), a.ip, a.port, a.protocol, a.at)
    print(json.dumps(result))
    return 0 if result["state"] == "candidate" else 2

if __name__ == "__main__":
    raise SystemExit(main())
