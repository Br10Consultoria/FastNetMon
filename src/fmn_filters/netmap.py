"""Read-only deterministic RouterOS NETMAP attribution for a reviewed NAT export.

Supports direct srcnat jumps and nested unconditional source-prefix jumps.
A result is a mapping candidate, not proof of PPPoE identity or abuse.
Never executes RouterOS commands or persists the export.
"""
import argparse
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import shlex

MAX_BYTES = 2 * 1024 * 1024
MAX_RULES = 4096


def parse_export(text):
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("export excede limite")
    rules = []
    for line in text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line == "/ip firewall nat":
            continue
        tokens = shlex.split(line)
        if not tokens or tokens[0] != "add":
            raise ValueError("use somente /ip firewall nat export")
        rule = {}
        for token in tokens[1:]:
            key, sep, value = token.partition("=")
            if not sep or key in rule:
                raise ValueError("regra NAT nao suportada")
            rule[key] = value
        if rule.get("disabled") == "yes":
            continue
        rules.append(rule)
        if len(rules) > MAX_RULES:
            raise ValueError("muitas regras")
    return rules


def match_candidates(rules, public, port, protocol):
    public = IPv4Address(public)
    if protocol not in ("tcp", "udp") or not 1 <= int(port) <= 65535:
        raise ValueError("protocolo ou porta invalida")
    port = int(port)
    candidates = set()
    for rule in rules:
        if rule.get("action") != "netmap" or rule.get("protocol") != protocol:
            continue
        # Only the simple equal-length CIDR mapping is supported.
        try:
            out = IPv4Network(rule["to-addresses"], strict=False)
        except (KeyError, ValueError):
            continue
        if public not in out:
            continue
        try:
            lo, hi = map(int, rule["to-ports"].split("-"))
            src = IPv4Network(rule["src-address"])
        except (KeyError, ValueError):
            raise ValueError("NETMAP sem faixa ou prefixo valido")
        if not (1 <= lo <= hi <= 65535) or src.prefixlen != out.prefixlen:
            raise ValueError("NETMAP fora do perfil deterministico")
        if not lo <= port <= hi:
            continue
        if set(rule) - {"action", "chain", "protocol", "src-address", "to-addresses",
                        "to-ports", "disabled", "comment", "log", "log-prefix"}:
            raise ValueError("NETMAP condicional: revisao manual")
        private = IPv4Address(int(src.network_address) + int(public) - int(out.network_address))
        # Verify simple reachable jump path for the derived private address.
        chain = rule.get("chain")
        visited = set()
        while chain != "srcnat":
            if chain in visited or not chain:
                raise ValueError("cadeia NETMAP circular ou invalida")
            visited.add(chain)
            parents = []
            for jump in rules:
                if jump.get("action") != "jump" or jump.get("jump-target") != chain:
                    continue
                if set(jump) - {"action", "chain", "jump-target", "src-address",
                                "disabled", "comment", "log", "log-prefix"}:
                    raise ValueError("jump condicional: revisao manual")
                if private in IPv4Network(jump.get("src-address", "0.0.0.0/0"), strict=False):
                    parents.append(jump.get("chain"))
            if not parents:
                chain = None
                break
            if len(parents) != 1:
                raise ValueError("caminho NETMAP ambiguo")
            chain = parents[0]
        if chain == "srcnat":
            candidates.add(str(private))
    return sorted(candidates)


def aware(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp exige fuso")
    return dt.astimezone(timezone.utc)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("export", type=Path)
    p.add_argument("--public", required=True)
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--protocol", required=True, choices=("tcp", "udp"))
    p.add_argument("--at", required=True, help="hora do fluxo com fuso")
    p.add_argument("--valid-from", required=True, help="inicio confirmado pelo operador")
    p.add_argument("--valid-until", required=True, help="fim confirmado pelo operador (exclusivo)")
    a = p.parse_args(argv)
    try:
        if not aware(a.valid_from) <= aware(a.at) < aware(a.valid_until):
            raise ValueError("fluxo fora da vigencia confirmada")
        if a.export.stat().st_size > MAX_BYTES:
            raise ValueError("export excede limite")
        candidates = match_candidates(parse_export(a.export.read_text()), a.public, a.port, a.protocol)
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    print(json.dumps({"state": "candidate" if len(candidates) == 1 else "ambiguous" if candidates else "unresolved",
                      "candidates": candidates,
                      "qualification": "revisar precedencia, excecoes NAT e vigencia; confirmar RADIUS"}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
