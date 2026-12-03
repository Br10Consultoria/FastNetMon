"""Regras adicionais de observacao TCP; nunca configura ACL."""
import json
from pathlib import Path

PATH = Path("/etc/orbymon/managed/firewall-audit.json")
MAX_RULES = 32

def validate(rules):
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError("Máximo de 32 regras")
    out = []
    for r in rules:
        port, direction, scope, name = r["port"], r["direction"], r["scope"], r["name"]
        if type(port) is not int or not 1 <= port <= 65535 or port == 25:
            raise ValueError("Porta TCP 1–65535, exceto 25 (SMTP já monitorado)")
        if direction not in ("in", "out", "both"):
            raise ValueError("Sentido inválido")
        if scope not in ("all", "own", "customers") and not (scope.startswith("AS") and scope[2:].isdigit() and 1 <= int(scope[2:]) <= 4294967295):
            raise ValueError("Escopo inválido")
        if not isinstance(name, str) or not 1 <= len(name) <= 80 or type(r["enabled"]) is not bool:
            raise ValueError("Nome ou estado inválido")
        key = (port, direction, scope)
        if any((x["port"], x["direction"], x["scope"]) == key for x in out):
            raise ValueError("Regra duplicada")
        out.append(dict(port=port, direction=direction, scope=scope, name=name, enabled=r["enabled"]))
    return out

def load(path=PATH):
    try:
        return validate(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return []

def matches(row, direction, rules):
    label = row.get("network", "")
    own = label == "Rede própria" or label.startswith("Rede própria / AS")
    return [r["name"] for r in rules if r["enabled"] and r["port"] == row["dst_port"]
            and r["direction"] in (direction, "both") and label
            and (r["scope"] == "all" or r["scope"] == ("own" if own else "customers")
                 or label.endswith(" / " + r["scope"]) and r["scope"].startswith("AS"))]
