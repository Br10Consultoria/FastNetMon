"""Dashboard de redes BGP, gerado a partir do cadastro local.

Classificação por prefixo, não pelo ASN exportado. Sem alteração do F4.
O provisionamento é refeito após editar redes, clientes ou bordas.
"""
from __future__ import annotations

import argparse
import json
import re
from ipaddress import ip_network
from pathlib import Path

from build_asn_groups import MY, CH, target
from fmn_filters.bidir_config import read_config, load_profile
from fmn_filters.transit_customers import own_prefixes, validate_customers, consolidated_asns

NAME = "orbyflow-redes-bgp.json"


def label_sql(ch, text):
    # Nome configurável nunca é interpolado como literal SQL.
    h = text.encode("utf-8").hex()
    return "unhex('%s')" % h if ch else "CONVERT(UNHEX('%s') USING utf8mb4)" % h


def contains(ch, ip, cidr):
    n = ip_network(cidr)
    if ch:
        return "isIPAddressInRange(%s,'%s')" % (ip, n)
    return ("(LENGTH(INET6_ATON(%s))=%d AND INET6_ATON(%s) BETWEEN UNHEX('%s') AND UNHEX('%s'))"
            % (ip, len(n.network_address.packed), ip, n.network_address.packed.hex(), n.broadcast_address.packed.hex()))


def variable(name, label, choices):
    # Grafana custom variables use comma and colon as separators.
    safe = [(t.translate(str.maketrans({",": " ", ":": " ", "\\": " ", "$": " ", "{": " ", "}": " "})), v)
            for t, v in choices]
    return {"type": "custom", "name": name, "label": label,
            "query": ",".join(t + " : " + v for t, v in safe),
            "options": [{"text": t, "value": v, "selected": i == 0} for i, (t, v) in enumerate(safe)],
            "current": {"text": safe[0][0], "value": safe[0][1]},
            "hide": 0, "multi": False, "includeAll": False, "skipUrlSync": False}


def groups_for(cfg, profile):
    own = own_prefixes(cfg, profile)
    customers = validate_customers(cfg.get("transit_customers", []), own)
    groups = []
    if own:
        groups.append(("Rede própria", own))
    for c in customers:
        asn = "AS%d" % c["asn"]
        name = c["name"]
        if not re.search(r"(?<!\w)" + asn + r"(?!\w)", name, re.IGNORECASE):
            name += " (" + asn + ")"
        while any(name == label for label, _ in groups):
            name += " [cliente %d]" % len(groups)
        groups.append((name, c["cidrs"]))
    return groups


def queries(ch, cfg, groups, direction):
    ip, iface, number = ("p.dst_ip", "p.input_if", 0) if direction == "in" else ("p.src_ip", "p.output_if", 1)
    indexes = cfg["observation_ifindexes"][direction]
    if not indexes or any(type(i) is not int or not 0 < i <= 4294967295 for i in indexes):
        raise ValueError("ifIndexes de borda inválidos")
    cases = "CASE " + " ".join(
        "WHEN " + " OR ".join(contains(ch, ip, n) for n in cidrs) + " THEN '%d'" % i
        for i, (_, cidrs) in enumerate(groups)) + " ELSE 'none' END"
    names = "CASE gid " + " ".join("WHEN '%d' THEN %s" % (i, label_sql(ch, name))
                                   for i, (name, _) in enumerate(groups)) + " ELSE '' END"
    ipv6 = ("position(%s, ':')" if ch else "LOCATE(':', %s)") % ip
    cutoff = ("toStartOfMinute(now('UTC') - INTERVAL 3 MINUTE)" if ch
              else "DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL 3 MINUTE, '%Y-%m-%d %H:%i:00')")
    # MariaDB's percent signs are literal SQL (not DB-API parameters in Grafana).
    family = ("(${familia:sqlstring}='all' OR (${familia:sqlstring}='4' AND %s=0)"
              " OR (${familia:sqlstring}='6' AND %s>0))" % (ipv6, ipv6))
    base = ("FROM (SELECT p.bucket_utc AS time, " + cases + " AS gid, p.total_bytes, p.total_packets"
            " FROM orby_ip_pairs_minute p WHERE p.source='huawei' AND $__timeFilter(p.bucket_utc)"
            " AND p.bucket_utc < " + cutoff + " AND p.netflow_direction=" + str(number)
            + " AND " + iface + " IN (" + ",".join(map(str, sorted(set(indexes)))) + ")"
            + " AND " + family + ") t WHERE gid<>'none' AND (${rede:sqlstring}='all' OR gid=${rede:sqlstring})")
    series = "SELECT time," + names + " AS metric,SUM(total_bytes)*8/60 AS value " + base + " GROUP BY time,gid ORDER BY time"
    # Group by the ID and the label explicitly for both SQL dialects.
    series = series.replace("GROUP BY time,gid", "GROUP BY time,gid,metric")
    table = ("SELECT " + names + " AS Rede,SUM(total_bytes) AS Volume,SUM(total_packets) AS Pacotes,"
             + ("uniqExact(time)" if ch else "COUNT(DISTINCT time)") + " AS Minutos " + base
             + " GROUP BY gid,Rede ORDER BY Volume DESC")
    return series, table


def build(ch, cfg, profile, by_asn=False):
    groups = consolidated_asns(cfg, profile) if by_asn else groups_for(cfg, profile)
    scope = "ASN" if by_asn else "rede"
    palette = ("#5794F2", "#73BF69", "#FADE2A", "#FF9830", "#B877D9",
               "#F2495C", "#56A8B9", "#8AB8FF", "#E0B400", "#C8A0FF")
    colors = [{"matcher": {"id": "byName", "options": name},
               "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": palette[i % len(palette)]}}]}
              for i, (name, _) in enumerate(groups)]
    ds = CH if ch else MY
    dashboard = {"id": None, "uid": "orbyflow-asns-monitorados" if by_asn else "orbyflow-redes-bgp",
                 "title": "ASNs monitorados" if by_asn else "Redes e clientes BGP",
                 "description": "Banda por prefixo nas bordas Huawei. Cadastro atual aplicado ao histórico; "
                                "sem inferência de estado BGP. Reprovisione após editar o cadastro.",
                 "tags": ["orbyflow", "bgp", "trafego"], "editable": True, "schemaVersion": 41,
                 "version": 1, "timezone": "browser", "time": {"from": "now-15m", "to": "now"},
                 "refresh": "5m", "graphTooltip": 1, "panels": [], "templating": {"list": []}}
    if by_asn:
        dashboard["description"] = ("Consolidação dos prefixos cadastrados por ASN, incluindo rede própria e clientes. "
                                    "Não comprova anúncios BGP nem cobre caminhos fora das bordas.")
    obs = cfg.get("observation_ifindexes", {})
    if cfg.get("source") != "huawei" or not groups or not all(obs.get(d) for d in ("in", "out")):
        dashboard["panels"] = [{"id": 1, "type": "text", "title": "Configuração necessária",
                                "gridPos": {"x": 0, "y": 0, "w": 24, "h": 5},
                                "options": {"mode": "markdown", "content": "Cadastre redes públicas e as bordas Huawei no painel administrativo. Depois execute scripts/deploy-live-dashboards.sh."}}]
        return dashboard
    dashboard["templating"]["list"] = [
        variable("rede", "ASN" if by_asn else "Rede / cliente", [("Todos os ASNs" if by_asn else "Todas as redes", "all")] + [(name, str(i)) for i, (name, _) in enumerate(groups)]),
        variable("familia", "Família IP", [("IPv4 e IPv6", "all"), ("IPv4", "4"), ("IPv6", "6")])]
    for i, (direction, title) in enumerate((("in", "Download"), ("out", "Upload"))):
        series, table = queries(ch, cfg, groups, direction)
        dashboard["panels"].append(
            {"id": i+1, "type": "timeseries", "title": title + " por " + scope, "datasource": dict(ds),
             "description": "Estimativa NetStream por minuto, somente face correspondente na borda. "
                            "Últimos três minutos excluídos. Lacuna não significa zero ou rota retirada.",
             "gridPos": {"x": 0, "y": i*9, "w": 24, "h": 9}, "targets": target(ds, series, True),
             "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["mean", "max"], "showLegend": True},
                         "tooltip": {"mode": "multi", "sort": "desc"}},
             "fieldConfig": {"defaults": {"unit": "bps", "custom": {"lineWidth": 1, "fillOpacity": 10,
                             "showPoints": "never", "spanNulls": False, "stacking": {"mode": "none"}},
                             **({"displayName": "${__field.labels.metric}"} if ch else {})}, "overrides": colors}})
        dashboard["panels"].append(
            {"id": i+3, "type": "table", "title": title + " — volume e pacotes observados",
             "description": "Volume e pacotes no período selecionado; Minutos = buckets com fluxos. "
                            "Não some download e upload como banda única.",
             "datasource": dict(ds), "gridPos": {"x": i*12, "y": 18, "w": 12, "h": 8},
             "targets": target(ds, table), "options": {"showHeader": True},
             "fieldConfig": {"defaults": {}, "overrides": [
                 {"matcher": {"id": "byName", "options": "Volume"}, "properties": [{"id": "unit", "value": "decbytes"}]},
                 {"matcher": {"id": "byName", "options": "Pacotes"}, "properties": [{"id": "unit", "value": "short"}]}]}})
    return dashboard


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--clickhouse", action="store_true")
    ap.add_argument("--by-asn", action="store_true")
    args = ap.parse_args()
    cfg = read_config(args.config)
    args.output.write_text(json.dumps(build(args.clickhouse, cfg, load_profile(cfg), by_asn=args.by_asn), ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
