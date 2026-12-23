"""Calibracao experimental de saida em quatro blocos de 6h NAO sobrepostos.

Somente SELECT nos agregados historicos ja existentes. Nao altera limiares,
nao envia alertas, nao identifica assinante via IP publico CGNAT e nao
confunde varios servicos no mesmo IP com varredura comprovada.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from ipaddress import ip_address

from . import behavior_history as history
from .soc_notification_preview import _item, _select

BLOCK_HOURS = 6
BLOCKS = 4
MAX_CANDIDATES = 1000
MAX_ROWS = 120000
MAX_SOURCES = 100
MAX_RESULT = 30
MAX_SCAN_FINDINGS = 5000
SCAN_SLICES_PER_DAY = 144

# A etiqueta de origem nao identifica assinantes nem confirma titularidade.
SCOPE_LABELS = {
    "cgnat_pool": "pool CGNAT configurado",
    "explicit_dedicated": "dedicado no perfil (validar titularidade)",
    "infrastructure": "infraestrutura configurada",
    "protected_fallback": "protegido sem papel confirmado",
    "cgnat_private": "IP privado de CGNAT",
    "ipv6_protected": "IPv6 protegido",
    "external": "fora do perfil local",
    "invalid": "endereco invalido",
}


def _parse_end(raw):
    try:
        end = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
    except (TypeError, ValueError) as exc:
        raise ValueError("Fim UTC invalido, use YYYY-MM-DDTHH:00:00") from exc
    if end.minute or end.second:
        raise ValueError("Fim UTC precisa ser hora cheia")
    return end


def _ip_filter(value):
    if not value:
        return None
    try:
        ip = ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("IP de filtro invalido") from exc
    if ip.version != 4:
        raise ValueError("Filtro experimental suporta somente IPv4")
    return str(ip)


def _scope(ip, classifier):
    if classifier is None:
        return "nao verificado"
    try:
        origin = classifier.classification_origin(ip)
    except (AttributeError, ValueError, TypeError):
        return "nao verificado"
    return SCOPE_LABELS.get(origin, "nao verificado")


def audit(cur, end=None, ip_filter=None, classifier=None):
    """Le a pre-selecao persistente e os snapshots exatos de 24h.

    A quantidade de fatias com portas simultaneas eh calculada por fonte
    PUBLICA observada + protocolo + network. Em pools CGNAT, a fonte
    representa um agregado potencial de multiplos clientes.
    Nao reporta dados parciais quando uma das quatro janelas nao esta pronta.
    """
    ip_filter = _ip_filter(ip_filter)
    if end is None:
        rows = _select(cur, "SELECT MAX(bucket_end) FROM orby_behavior_long_windows "
                       "WHERE horizon=6 AND state='complete' AND available=6")
        if not rows or rows[0][0] is None:
            raise RuntimeError("Sem agregados completos de 6h")
        end = rows[0][0]
    if not isinstance(end, datetime) or end.tzinfo is not None or any(
            (end.minute, end.second, end.microsecond)):
        raise ValueError("Fim UTC precisa ser datetime sem timezone e hora cheia")
    ends = [end - timedelta(hours=BLOCK_HOURS * i)
            for i in reversed(range(BLOCKS))]
    placeholders = ",".join(["%s"] * BLOCKS)
    metadata = _select(
        cur, "SELECT bucket_end,state,available FROM orby_behavior_long_windows "
             "WHERE horizon=6 AND bucket_end IN (" + placeholders + ")",
        tuple(ends))
    states = {t: (state, available) for t, state, available in metadata}
    if len(metadata) != len(states):
        raise RuntimeError("Agregados historicos duplicados; nao gerar parcial")
    for t in ends:
        state, available = states.get(t, ("missing", 0))
        if state != "complete" or available != 6:
            raise RuntimeError(
                "Bloco 6h %s UTC incompleto (%s %s/6). "
                "Corrija a cobertura antes de comparar; nenhum resultado parcial." %
                (t, state, available))

    candidate_sql = (
        "SELECT bucket_end,protocol,direction,kind,network,ip,port,"
        "peers,slices,records,detail FROM orby_behavior_long_findings "
        "WHERE horizon=6 AND direction='out' AND kind='persistent' "
        "AND bucket_end IN (" + placeholders + ")")
    candidate_args = tuple(ends)
    if ip_filter:
        candidate_sql += " AND ip=%s"
        candidate_args += (ip_filter,)
    candidates = _select(
        cur, candidate_sql +
        " ORDER BY bucket_end,network,ip,protocol,port LIMIT %s",
        candidate_args + (MAX_CANDIDATES + 1,))
    if len(candidates) > MAX_CANDIDATES:
        raise RuntimeError("Limite de candidatos excedido; nao retornar parcial")
    source_signatures = defaultdict(dict)
    sigs = defaultdict(dict)
    incomplete_metadata = 0
    for bucket, *rest in candidates:
        item = _item(rest)
        if ip_filter and item["ip"] != ip_filter:
            continue
        key = (item["network"], item["ip"], item["protocol"])
        signature = key + (item["port"],)
        if item.get("qualified_hours") is None:
            incomplete_metadata += 1
        sigs[signature][bucket] = item
        source_signatures[key][item["port"]] = True

    if len(source_signatures) > MAX_SOURCES:
        raise RuntimeError("Mais de %s fontes; refine pelo IP para auditoria completa." %
                           MAX_SOURCES)
    aggregates = {}
    total_rows = 0
    for bucket in ends:
        state, covered, rows, _thresholds, reason = history.load(
            cur, bucket, BLOCK_HOURS)
        if state != "complete" or covered != BLOCK_HOURS:
            raise RuntimeError("Snapshots 6h nao disponiveis em %s UTC: %s (%s/6). "
                               "Nao gerar parcial. %s" %
                               (bucket, state, covered, reason))
        total_rows += len(rows)
        if total_rows > MAX_ROWS:
            raise RuntimeError("Mais de %s pares/fatias; nao gerar resultado parcial." %
                               MAX_ROWS)
        for proto, direction, network, src, dst, port, slice_id, count in rows:
            if direction != "out" or (network, src, proto) not in source_signatures:
                continue
            key = (network, src, proto)
            if key not in aggregates:
                aggregates[key] = {
                    "by_slice": defaultdict(set),
                    "by_target_slice": defaultdict(set),
                    "destinations": set(),
                    "records": 0,
                    "ports": set(),
                    "blocks": set(),
                }
            data = aggregates[key]
            stamp = int(slice_id)
            port = int(port)
            data["by_slice"][stamp].add(port)
            data["by_target_slice"][(stamp, dst)].add(port)
            data["destinations"].add(dst)
            data["records"] += int(count)
            data["ports"].add(port)
            data["blocks"].add(bucket)

    # Correlacao read-only com scan TCP existente. Falta de janelas de scan
    # nao pode ser interpretada como ausencia de sinais de varredura.
    scan_windows = _select(
        cur, "SELECT bucket_end FROM orby_scan_windows WHERE "
             "bucket_end>%s AND bucket_end<=%s "
             "ORDER BY bucket_end LIMIT %s",
        (end - timedelta(hours=24), end, SCAN_SLICES_PER_DAY + 1))
    if len(scan_windows) > SCAN_SLICES_PER_DAY or len(set(scan_windows)) != len(scan_windows):
        raise RuntimeError("Cobertura de scan invalida; nao apresentar parcial")
    scan_window_times = {row[0] for row in scan_windows}
    scan_sql = (
        "SELECT bucket_end,src_ip,kind,target_key "
        "FROM orby_scan_findings WHERE direction='out' "
        "AND bucket_end>%s AND bucket_end<=%s")
    scan_args = (end - timedelta(hours=24), end)
    if ip_filter:
        scan_sql += " AND src_ip=%s"
        scan_args += (ip_filter,)
    scan_hits = _select(
        cur, scan_sql + " ORDER BY bucket_end DESC LIMIT %s",
        scan_args + (MAX_SCAN_FINDINGS + 1,))
    if len(scan_hits) > MAX_SCAN_FINDINGS:
        raise RuntimeError("Limite de achados scan excedido; nao apresentar parcial")
    scan_by_ip = defaultdict(list)
    for stamp, src, kind, target in scan_hits:
        if stamp not in scan_window_times:
            raise RuntimeError("Achado scan sem janela registrada (%s): nao apresentar parcial" % stamp)
        scan_by_ip[src].append((stamp, kind, target))

    sources = []
    for network, ip, proto in source_signatures:
        key = (network, ip, proto)
        data = aggregates.get(key)
        if data is None:
            # Uma linha pre-selecionada deveria ter fonte nos snapshots originais.
            raise RuntimeError("Achado sem snapshot correspondente: %s %s. "
                               "Nao gerar resultado parcial." % (ip, proto))
        selected = [ (port, sigs[key + (port,)]) for port in source_signatures[key] ]
        selected.sort()
        multi_slices = sum(len(ports) >= 2 for ports in data["by_slice"].values())
        same_target = sum(len(ports) >= 2 for ports in data["by_target_slice"].values())
        total_slices = len(data["by_slice"])
        candidate_blocks = {b for _, obs in selected for b in obs}
        if same_target:
            pattern = "multiporta no mesmo destino/fatia"
        elif multi_slices:
            pattern = "multiporta em destinos/servicos distintos"
        else:
            pattern = "porta unica por fatia"
        sources.append({
            "ip": ip, "network": network, "protocol": proto,
            "scope": _scope(ip, classifier),
            "candidate_ports": [p for p, _ in selected],
            "snapshot_ports": sorted(data["ports"]),
            "candidate_signatures": len(selected),
            "candidate_observations": sum(len(x) for _, x in selected),
            "candidate_blocks": len(candidate_blocks),
            "candidate_block_ends": sorted(candidate_blocks),
            "max_qualified_hours": max(
                (v.get("qualified_hours") or 0 for _, obs in selected for v in obs.values()),
                default=0),
            "observed_slices": total_slices,
            "multiport_slices": multi_slices,
            "multiport_pct": round(multi_slices * 100 / total_slices, 1)
                             if total_slices else 0,
            "same_target_multiport_slices": same_target,
            "different_destinations": len(data["destinations"]),
            "records": data["records"],
            "scan_tcp_findings": len(scan_by_ip[ip]) if proto == "tcp" else 0,
            "scan_tcp_kinds": sorted({hit[1] for hit in scan_by_ip[ip]})
                              if proto == "tcp" else [],
            "scan_tcp_window_count": len({hit[0] for hit in scan_by_ip[ip]})
                                     if proto == "tcp" else 0,
            "pattern": pattern,
        })
    sources.sort(key=lambda x: (
        -x["candidate_blocks"], -x["same_target_multiport_slices"],
        -x["multiport_slices"], -x["candidate_observations"], x["ip"]))
    if ip_filter and not sources:
        warning = "IP nao apareceu na pre-selecao de saida destes quatro blocos."
    else:
        warning = None
    return {
        "start_utc": end - timedelta(hours=24), "end_utc": end,
        "blocks_complete": len(ends), "blocks_expected": BLOCKS,
        "preselected_outbound": len(candidates),
        "preselected_matching_filter": sum(len(obs) for obs in sigs.values()),
        "source_count": len(sources),
        "signature_count": len(sigs),
        "snapshot_rows_checked": total_rows,
        "metadata_incomplete": incomplete_metadata,
        "scan_windows_observed": len(scan_windows),
        "scan_windows_expected": SCAN_SLICES_PER_DAY,
        "scan_findings_observed": len(scan_hits),
        "filtered_ip": ip_filter,
        "sources": sources[:MAX_RESULT],
        "sources_truncated": len(sources) > MAX_RESULT,
        "warnings": [w for w in (
            warning,
            "Janela de snapshots eh limitada a 72h pela retencao atual; "
            "relatorio nao recria dados expirados.",
            "Somente fontes que passaram pela pre-selecao de saida; nao mede "
            "falsos negativos, ataques confirmados ou recall.",
            "Multiporta em IP CGNAT publico pode agregar assinantes diferentes. "
            "Sem porta publica de origem e log NAT, nao ha atribuicao de cliente.",
            ("Cobertura do detector TCP scan %s/%s janelas; "
             "scan ausente nao equivale a trafego normal." %
             (len(scan_windows), SCAN_SLICES_PER_DAY)
             if len(scan_windows) < SCAN_SLICES_PER_DAY else None),
            "Correlacao de scan e comportamento compartilha o NetStream: "
            "nao sao provas independentes nem validam ataque.",
            "Mesmo destino em multiplas portas na mesma fatia nao comprova "
            "sucesso de conexao nem varredura maliciosa.",
            "Os blocos 6h sao independentes entre si; ocorrencias dentro "
            "do mesmo bloco ainda podem repetir a mesma atividade."
        ) if w],
        "read_only": True, "alerts_sent": 0, "rules_changed": 0,
    }


def main():
    from .mysql_sink import connection_from_env
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--utc-end", help="Fim de 24h: YYYY-MM-DDTHH:00:00 UTC")
    p.add_argument("--ip", help="IP publico de saida, opcional")
    p.add_argument("--config", default="/etc/orbymon/bidir.json")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    try:
        end = _parse_end(args.utc_end) if args.utc_end else None
        _ip_filter(args.ip)
    except ValueError as exc:
        p.error(str(exc))
    classifier = None
    scope_warning = None
    try:
        from .bidir_config import build_scopes, load_profile, read_config
        cfg = read_config(args.config)
        classifier = build_scopes(cfg, load_profile(cfg))
    except (ValueError, OSError, KeyError) as exc:
        scope_warning = "Mapa de origem nao confirmado: %s" % type(exc).__name__
    db = connection_from_env(read_timeout=30)
    try:
        with db.cursor() as cur:
            report = audit(cur, end=end, ip_filter=args.ip, classifier=classifier)
        db.rollback()
    finally:
        db.close()
    if scope_warning:
        report["warnings"].insert(0, scope_warning)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, default=str))
        return
    print("ORBYFLOW SAIDA | CALIBRACAO EXPERIMENTAL SOMENTE LEITURA")
    print("UTC %s a %s | blocos=%d/%d candidatos=%d assinaturas=%d "
          "fontes=%d metadados_incompletos=%d" %
          (report["start_utc"], report["end_utc"], report["blocks_complete"],
           report["blocks_expected"], report["preselected_matching_filter"],
           report["signature_count"], report["source_count"],
           report["metadata_incomplete"]))
    print("SCAN TCP | janelas=%d/%d achados=%d (mesma fonte NetStream)" %
          (report["scan_windows_observed"], report["scan_windows_expected"],
           report["scan_findings_observed"]))
    for row in report["sources"]:
        print("IP=%s %s escopo=%s blocos=%d portas_candidatas=%s "
              "portas_snapshot=%s fatias=%d multiporta=%d (%.1f%%) "
              "mesmo_destino_fatia=%d destinos=%d horas_max=%d "
              "scan_tcp=%d/%d_janelas padrao=%s" %
              (row["ip"], row["protocol"], row["scope"],
               row["candidate_blocks"], row["candidate_ports"],
               row["snapshot_ports"], row["observed_slices"],
               row["multiport_slices"], row["multiport_pct"],
               row["same_target_multiport_slices"],
               row["different_destinations"], row["max_qualified_hours"],
               row["scan_tcp_findings"], row["scan_tcp_window_count"],
               row["pattern"]))
    if report["sources_truncated"]:
        print("LIMITE: Apenas os %d primeiros exibidos; use --ip." % MAX_RESULT)
    for warning in report["warnings"]:
        print("LIMITE: " + warning)
    print("Nenhuma regra alterada; nenhuma notificacao enviada.")


if __name__ == "__main__":
    main()
