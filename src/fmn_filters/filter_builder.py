"""Compositor seguro de filtros nfdump para a pagina Analise avancada.

Monta uma expressão a partir de criterios estruturados, sem executar comandos
nem tentar interpretar a linguagem inteira do nfdump. O filtro manual continua
disponivel e pode ser combinado por AND/OR.
"""
from __future__ import annotations

from ipaddress import ip_address, ip_network
import re

from .analysis_catalog import service_clause
from .asn_groups import parse_members


SCOPES = {
    "any": "",
    "incoming": "@dst_rede",
    "outgoing": "@src_rede",
    "pools_in": "@dst_pools",
    "pools_out": "@src_pools",
    "subscribers": "@assinantes",
}
PROTOCOLS = {"any": "", "tcp": "proto tcp", "udp": "proto udp",
             "icmp": "proto icmp", "icmp6": "proto 58",
             "gre": "proto gre", "esp": "proto esp"}
FLAGS = {"any": "", "syn": "flags S and not flags AFRPU",
         "synack": "flags SA", "rst": "flags R", "ack": "flags A"}


def _cidr(side: str, raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    try:
        if "/" in raw:
            return f"{side} net {ip_network(raw, strict=False)}"
        return f"{side} ip {ip_address(raw)}"
    except ValueError as exc:
        raise ValueError(f"{side}: informe IP ou CIDR válido") from exc


def _ports(side: str, raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    items = [i for i in re.split(r"[,\s]+", raw) if i]
    if len(items) > 32 or any(not i.isascii() or not i.isdigit() or int(i) > 65535 for i in items):
        raise ValueError(f"{side}: use até 32 portas entre 0 e 65535, separadas por espaço/vírgula")
    numbers = list(dict.fromkeys(int(i) for i in items))
    if len(numbers) == 1:
        return f"{side} port {numbers[0]}"
    return f"{side} port in [" + " ".join(map(str, numbers)) + "]"


def _counter(name: str, raw: str, maxval: int) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    if not raw.isascii() or not raw.isdigit() or not 0 <= int(raw) <= maxval:
        raise ValueError(f"{name}: informe um inteiro entre 0 e {maxval}")
    return f"{name} > {int(raw)}"


def _number(name: str, raw: str, minimum: int, maximum: int, prefix: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    if not raw.isascii() or not raw.isdigit() or not minimum <= int(raw) <= maximum:
        raise ValueError(f"{name}: informe valor entre {minimum} e {maximum}")
    return prefix + str(int(raw))


def _asn_group(form, groups):
    """Converte um grupo cadastrado de ASN/CDN em expressão nfdump validada.

    O grupo não identifica automaticamente aplicativos/CDNs por payload; apenas
    ASNs e CIDRs explicitamente mantidos no cadastro de grupos.
    """
    key = str(form.get("ui_asn_group", "")).strip()
    if not key:
        return ""
    if not key.isascii() or not key.isdecimal():
        raise ValueError("identificador do grupo ASN inválido")
    selected = next((g for g in (groups or []) if str(g.get("id")) == key), None)
    if selected is None:
        raise ValueError("grupo ASN/CDN inexistente ou indisponível")
    side = str(form.get("ui_group_side", "dst") or "dst")
    if side not in ("src", "dst"):
        raise ValueError("lado do grupo ASN/CDN inválido")
    asns, cidrs = parse_members(selected.get("members", ""))
    if not asns and not cidrs:
        raise ValueError("grupo ASN/CDN não tem membros")
    clauses = []
    if asns:
        if len(asns) == 1:
            clauses.append(f"{side} as {asns[0]}")
        else:
            clauses.append(f"{side} as in [" + " ".join(str(a) for a in asns) + "]")
    clauses += [f"{side} net {c}" for c in cidrs]
    block = "(" + " or ".join(clauses) + ")"
    if len(block) > 2800:
        raise ValueError("grupo muito grande para nfdump; reduza ASNs/CIDRs")
    return block


def _country(form):
    code = str(form.get("ui_country", "")).strip().upper()
    if not code:
        return ""
    if not re.fullmatch(r"[A-Z]{2}", code):
        raise ValueError("país: informe código ISO de duas letras (ex.: BR, US)")
    side = str(form.get("ui_country_side", "dst") or "dst")
    if side not in ("src", "dst"):
        raise ValueError("lado do país inválido")
    # Aspas necessárias para códigos ISO que coincidem com palavras reservadas
    # do nfdump (ex.: IN). Somente caracteres [A-Z] são permitidos.
    return f'{side} geo "{code}"'


def compose(form, existing="", groups=None) -> str:
    """Acrescenta um bloco guiado à expressão manual e devolve filtro nfdump."""
    scope = str(form.get("ui_scope", "any") or "any")
    proto = str(form.get("ui_proto", "any") or "any")
    flags = str(form.get("ui_flags", "any") or "any")
    if scope not in SCOPES or proto not in PROTOCOLS or flags not in FLAGS:
        raise ValueError("escopo, protocolo ou flags inválidos")
    if flags != "any" and proto != "tcp":
        raise ValueError("filtros por flags exigem protocolo TCP")
    parts = [SCOPES[scope], _cidr("src", str(form.get("ui_src", ""))),
             _cidr("dst", str(form.get("ui_dst", ""))), PROTOCOLS[proto]]
    sports = _ports("src", str(form.get("ui_sports", "")))
    dports = _ports("dst", str(form.get("ui_dports", "")))
    if proto in ("icmp", "icmp6", "gre", "esp") and (sports or dports):
        raise ValueError("portas TCP/UDP não se aplicam ao protocolo selecionado")
    parts += [sports, dports, FLAGS[flags]]
    parts += [_asn_group(form, groups), _country(form),
              service_clause(str(form.get("ui_service", "")).strip(),
                             str(form.get("ui_service_side", "dst") or "dst"))]
    parts.extend((
        _number("ASN origem", str(form.get("ui_src_asn", "")), 1, 4294967295, "src as "),
        _number("ASN destino", str(form.get("ui_dst_asn", "")), 1, 4294967295, "dst as "),
    ))
    icmp_type = str(form.get("ui_icmp_type", "")).strip()
    icmp_code = str(form.get("ui_icmp_code", "")).strip()
    if (icmp_type or icmp_code) and proto not in ("icmp", "icmp6"):
        raise ValueError("tipo/código ICMP exigem protocolo ICMP ou ICMPv6")
    parts += [
        _number("tipo ICMP", icmp_type, 0, 255, "icmp-type "),
        _number("código ICMP", icmp_code, 0, 255, "icmp-code "),
    ]
    for field, label in (("ui_inif", "in if"), ("ui_outif", "out if")):
        raw = str(form.get(field, "")).strip()
        if raw:
            if not raw.isascii() or not raw.isdigit() or not 0 <= int(raw) <= 4294967295:
                raise ValueError(f"{label}: índice de interface inválido")
            parts.append(f"{label} {int(raw)}")
    parts += [_counter("bytes", str(form.get("ui_bytes_min", "")), 10**15),
              _counter("packets", str(form.get("ui_packets_min", "")), 10**15),
              _number("máximo de bytes", str(form.get("ui_bytes_max", "")), 0, 10**15, "bytes < "),
              _number("máximo de pacotes", str(form.get("ui_packets_max", "")), 0, 10**15, "packets < "),
              _number("duração mínima (ms)", str(form.get("ui_duration_min", "")), 0, 10**12, "duration > ")]
    clauses = [x for x in parts if x]
    if not clauses:
        raise ValueError("escolha pelo menos um critério do construtor")
    block = " and ".join(f"({x})" if " and " in x or " or " in x else x for x in clauses)
    if str(form.get("ui_negate", "")) == "1":
        block = "not (" + block + ")"
    existing = (existing or "").strip()
    if existing:
        if len(existing) > 4000:
            raise ValueError("filtro manual longo demais")
        logic = str(form.get("ui_join", "and")).lower()
        if logic not in ("and", "or"):
            raise ValueError("operador de combinação inválido")
        block = f"({existing}) {logic} ({block})"
    if len(block) > 4000:
        raise ValueError("filtro combinado excedeu 4000 caracteres")
    return block
