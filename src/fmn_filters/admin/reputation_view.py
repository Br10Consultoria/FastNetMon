"""Filtros de reputacao e CSV de leitura, com CIDR e datas UTC.

Nao executa consultas externas ou altera o agendamento.  O CSV eh produzido
somente depois da autenticacao do painel e nao contem credenciais de API.
"""
from __future__ import annotations

import csv
from datetime import date, datetime, time, timedelta
from io import StringIO
from ipaddress import ip_network


def parse_filters(args, allowed_sources):
    estado = (args.get("estado") or "ativos").strip()
    if estado not in ("ativos", "historico", "todos"):
        raise ValueError("Situacao deve ser ativos, historico ou todos")
    fonte = (args.get("fonte") or "").strip()
    if fonte and fonte not in allowed_sources:
        raise ValueError("Fonte de blacklist invalida")
    bloco = (args.get("bloco") or "").strip()
    if len(bloco) > 50:
        raise ValueError("Bloco CIDR muito extenso")
    rede = None
    if bloco:
        try:
            rede = ip_network(bloco, strict=False)
        except ValueError:
            raise ValueError("Bloco invalido: informe IPv4, IPv6 ou CIDR") from None
        bloco = str(rede)
    dates = []
    for name in ("de", "ate"):
        raw = (args.get(name) or "").strip()
        if raw and (len(raw) != 10 or not raw[:4].isdigit()):
            raise ValueError("Data invalida: informe AAAA-MM-DD")
        try:
            d = date.fromisoformat(raw) if raw else None
        except ValueError:
            raise ValueError("Data invalida: informe AAAA-MM-DD") from None
        dates.append(d)
    inicio, fim = dates
    if inicio and fim and inicio > fim:
        raise ValueError("A data inicial nao pode ser posterior a final")
    if fim and fim.year >= 9999:
        raise ValueError("Data final muito distante")
    return {
        "estado": estado, "fonte": fonte, "bloco": bloco,
        "de": inicio.isoformat() if inicio else "",
        "ate": fim.isoformat() if fim else "",
        "rede": rede,
        "desde_utc": datetime.combine(inicio, time.min) if inicio else None,
        "ate_utc_exclusivo": datetime.combine(fim + timedelta(days=1), time.min) if fim else None,
    }


def public_query_filters(filters):
    return {key: filters[key] for key in ("estado", "fonte", "bloco", "de", "ate")}


def match_block(record, filters):
    selected = filters.get("rede")
    if selected is None:
        return True
    try:
        entry = ip_network(record["entry"], strict=False)
    except (TypeError, ValueError):
        return False
    return entry.overlaps(selected)


def group_listings(records):
    """Uma linha CSV por IP/bloco, mesmo quando presente em varias fontes."""
    groups = {}
    for row in records:
        entry = row["entry"]
        item = groups.setdefault(entry, {
            "entry": entry, "scope": row["scope"], "pool": row["pool"],
            "lists": [], "desde": row["desde"], "visto": row["visto"],
            "saiu": row["saiu"], "has_active": False,
        })
        item["lists"].append(row)
        item["has_active"] |= row["saiu"] is None
        for key, function in (("desde", min), ("visto", max)):
            a, b = item[key], row[key]
            if a is None:
                item[key] = b
            elif b is not None:
                item[key] = function(a, b)
        if row["saiu"] is not None:
            old = item["saiu"]
            item["saiu"] = max(old, row["saiu"]) if old else row["saiu"]
    return list(groups.values())


def _cell(value):
    if value is None:
        return ""
    value = str(value)
    # Excel/Calc podem interpretar valores iniciando com estes caracteres
    # como formula, mesmo quando vierem de registros externos.
    if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        value = "'" + value
    return value


def csv_export(groups):
    output = StringIO(newline="")
    writer = csv.writer(output, delimiter=";", lineterminator="\r\n")
    writer.writerow(("IP ou bloco", "Situacao", "Tipo", "Pool CGNAT",
                     "Listas", "Total de listas", "Categorias",
                     "Primeira deteccao UTC", "Ultima confirmacao UTC", "Saida UTC"))
    for item in groups:
        listings = item["lists"]
        labels = sorted({r["lista"] for r in listings})
        categories = sorted({r["categoria"] for r in listings})
        writer.writerow([_cell(value) for value in (
            item["entry"], "Ativo" if item["has_active"] else "Historico",
            item["scope"], item["pool"], " | ".join(labels), len(labels),
            " | ".join(categories), item["desde"], item["visto"],
            "" if item["has_active"] else item["saiu"]
        )])
    # UTF-8 BOM facilita o reconhecimento automatico no Excel.
    return "\ufeff" + output.getvalue()
