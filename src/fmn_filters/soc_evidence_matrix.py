"""Matriz experimental de evidencias SOC entrada/saida, SOMENTE LEITURA.

Quatro blocos completos de 6h sem sobreposicao. Correlaciona snapshots
NetStream com achados comportamentais/scan TCP+UDP e contexto C2, sem
confundir sensores derivados da MESMA coleta com provas independentes.

Nunca altera regras, casos, timers, rede, NAT, Telegram ou mitigacao.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from ipaddress import ip_address

from . import behavior_history as hist
from .soc_notification_preview import _item, _select
from .soc_outbound_calibration import _scope, _parse_end, _ip_filter

BLOCKS = 4
HOURS = 6
MAX_CANDIDATES = 2000
MAX_SOURCES = 120
MAX_SNAPSHOT_ROWS = 120000
MAX_SCAN_FINDINGS = 5000
MAX_THREAT_ROWS = 1000
MAX_OUTPUT = 60
SCAN_EXPECTED = 144
ROLE = {
    ("in", "distributed"): "alvo_local",
    ("in", "persistent"): "origem_externa_observada",
    ("out", "persistent"): "origem_publica_observada",
    ("out", "distributed"): "destino_externo_observado",
}
RISK_KINDS = frozenset(("horizontal", "vertical"))


def _key(item):
    return (item["direction"], item["kind"], item["protocol"],
            item["network"], item["ip"])


def _validated_end(end):
    if (not isinstance(end, datetime) or end.tzinfo is not None
            or any((end.minute, end.second, end.microsecond))):
        raise ValueError("Fim UTC deve ser hora cheia e sem timezone")
    return end


def _snapshot_accumulator():
    return {
        "by_slice": defaultdict(set),
        "by_peer_slice": defaultdict(set),
        "remote": set(),
        "ports": set(),
        "records": 0,
    }


def _snapshot_add(data, port, stamp, peer, records):
    data["by_slice"][int(stamp)].add(int(port))
    data["by_peer_slice"][(int(stamp), peer)].add(int(port))
    data["remote"].add(peer)
    data["ports"].add(int(port))
    data["records"] += int(records)


def _scan_coverage(cur, table, start, end):
    try:
        rows = _select(cur,
            "SELECT bucket_end FROM " + table +
            " WHERE bucket_end>%s AND bucket_end<=%s "
            "ORDER BY bucket_end LIMIT %s",
            (start, end, SCAN_EXPECTED + 1))
    except Exception:
        return {"status": "unavailable", "complete": False,
                "observed": 0, "expected": SCAN_EXPECTED,
                "slots": set()}
    expected = {start + timedelta(minutes=10*i)
                for i in range(1, SCAN_EXPECTED + 1)}
    slots = [t[0] for t in rows]
    if len(slots) != len(set(slots)) or not set(slots).issubset(expected):
        raise RuntimeError("Cobertura do detector malformada: " + table)
    if len(slots) > SCAN_EXPECTED:
        raise RuntimeError("Limite da cobertura excedido: " + table)
    return {
        "status": "complete" if len(slots) == SCAN_EXPECTED else "partial",
        "complete": len(slots) == SCAN_EXPECTED,
        "observed": len(slots), "expected": SCAN_EXPECTED,
        "slots": set(slots),
    }


def _scan_rows(cur, table, start, end, coverage, ip_filter=None):
    if coverage["status"] == "unavailable":
        return [], True
    sql = ("SELECT bucket_end,direction,kind,src_ip,target_key,detail "
           "FROM " + table + " WHERE bucket_end>%s AND bucket_end<=%s "
           "AND kind IN ('horizontal','vertical')")
    args = (start, end)
    # Entrada: src_ip representa origem remota, nunca o alvo local.
    # Saida: podemos restringir src_ip sem perder essa distincao.
    if ip_filter:
        sql += " AND (direction='in' OR (direction='out' AND src_ip=%s))"
        args += (ip_filter,)
    sql += " ORDER BY bucket_end DESC LIMIT %s"
    try:
        rows = _select(cur, sql, args + (MAX_SCAN_FINDINGS + 1,))
    except Exception:
        return [], True
    if len(rows) > MAX_SCAN_FINDINGS:
        raise RuntimeError("Limite de scan em %s; sem resultado parcial" % table)
    if any(row[0] not in coverage["slots"] for row in rows):
        raise RuntimeError("Achado scan sem janela processada em %s" % table)
    return rows, False


def _scan_matches(hit, key):
    stamp, direction, kind, src, target, raw = hit
    k_direction, k_kind, proto, network, ip = key
    if direction != k_direction or kind not in RISK_KINDS:
        return False, False
    if k_kind == "persistent":
        return src == ip, False
    # Na entrada, o IP local eh alvo, nao src_ip da origem externa;
    # na saida distribuida, o IP remoto tambem e alvo.
    if kind == "vertical" and target == ip:
        return True, False
    try:
        detail = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    except (TypeError, ValueError):
        return False, True
    if not isinstance(detail, dict):
        return False, True
    evidence = detail.get("evidence")
    if not isinstance(evidence, list):
        return False, True
    hit_dst = any(isinstance(e, dict) and e.get("dst_ip") == ip
                  for e in evidence)
    return hit_dst, bool(detail.get("truncated"))


def _threat_context(cur, start, end, keys):
    """Opcional, contextual. SQL falhou => indisponivel, nunca zero seguro.

    A tabela de hits de saida pode agregar multiplos assinantes NAT;
    nao fornece prova de autoria nem atribui usuario.
    """
    outbound = {k[4] for k in keys if k[:2] == ("out", "persistent")}
    inbound = {k[4] for k in keys if k[:2] == ("in", "distributed")}
    counts = defaultdict(set)
    status = {"out": "available", "in": "available"}
    queries = (
        ("out", "orby_threat_hits", "public_ip", outbound),
        ("in", "orby_threat_inbound", "target_ip", inbound),
    )
    for direction, table, field, targets in queries:
        if not targets:
            continue
        if len(targets) > MAX_SOURCES:
            raise RuntimeError("Muitas fontes de C2 para correlacionar")
        marks = ",".join("%s" for _ in targets)
        sql = ("SELECT " + field + ",remote_ip,protocol,category "
               "FROM " + table + " WHERE category='bot' "
               "AND last_seen>=%s AND first_seen<=%s "
               "AND " + field + " IN (" + marks + ") "
               "ORDER BY last_seen DESC LIMIT %s")
        try:
            rows = _select(cur, sql,
                           (start, end) + tuple(sorted(targets)) +
                           (MAX_THREAT_ROWS + 1,))
        except Exception:
            status[direction] = "unavailable"
            continue
        if len(rows) > MAX_THREAT_ROWS:
            status[direction] = "limit"
            continue
        for observed_ip, remote_ip, protocol, category in rows:
            counts[(direction, observed_ip, str(protocol).lower())].add(remote_ip)
    return counts, status


def _classify(row):
    """Prioridade de REVISAO, nunca probabilidade de ataque."""
    if row["metadata_incomplete"]:
        return "DADOS_INSUFICIENTES", "Metadados da pre-selecao incompletos."
    direction, kind = row["direction"], row["kind"]
    role = row["role"]
    if role == "alvo_local":
        if (row["candidate_blocks"] >= 2 and row["max_qualified_hours"] >= 4
                and row["max_peers"] >= 24 and row["max_slices"] >= 12):
            return ("REVISAO_PRIORITARIA_ENTRADA",
                    "Concentracao distribuida recorrente sobre alvo/porta; validar logs do alvo.")
        return ("OBSERVAR_ENTRADA",
                "Distribuicao observada, ainda sem persistencia forte para priorizar.")
    if role == "origem_publica_observada":
        if row["scope_origin"] == "cgnat_pool":
            return ("CGNAT_AGREGADO",
                    "IP publico compartilhado; nao associar scan ou portas a um assinante.")
        if row["scope_origin"] not in ("explicit_dedicated", "infrastructure"):
            return ("ORIGEM_NAO_CONFIRMADA",
                    "Papel do IP nao confirmado; exige topologia e mapeamento NAT.")
        if (row["candidate_blocks"] >= 2 and row["max_qualified_hours"] >= 2
                and (row["same_peer_multiport_slices"] >= 2
                     or row["scan_findings"] >= 2)):
            return ("CORRELACAO_PARA_REVISAO",
                    "Sinais recorrentes de saida; mesmo NetStream nao valida ataque.")
        return ("OBSERVAR_SAIDA",
                "Persistencia/varredura sem prova suficiente para priorizar.")
    if role == "origem_externa_observada":
        return ("ORIGEM_EXTERNA_A_REVISAR",
                "IP remoto observado em trafego recebido; nao confundir com alvo local.")
    return ("DESTINO_EXTERNO_CONTEXTO",
            "Destino remoto pode agregar clientes legitimos; nao inferir ataque.")


def audit(cur, end=None, ip_filter=None, classifier=None):
    ip_filter = _ip_filter(ip_filter)
    if end is None:
        found = _select(cur,
            "SELECT MAX(bucket_end) FROM orby_behavior_long_windows "
            "WHERE horizon=6 AND state='complete' AND available=6")
        if not found or found[0][0] is None:
            raise RuntimeError("Sem janelas historicas 6h completas")
        end = found[0][0]
    end = _validated_end(end)
    start = end - timedelta(hours=24)
    blocks = [end - timedelta(hours=6*i) for i in (3, 2, 1, 0)]
    marks = ",".join("%s" for _ in blocks)
    recorded = _select(cur,
        "SELECT bucket_end,state,available FROM orby_behavior_long_windows "
        "WHERE horizon=6 AND bucket_end IN (" + marks + ")",
        tuple(blocks))
    if len(recorded) != len({x[0] for x in recorded}):
        raise RuntimeError("Janelas historicas duplicadas; nenhum parcial")
    observed = {t: (state, int(avail)) for t, state, avail in recorded}
    for bucket in blocks:
        state, available = observed.get(bucket, ("missing", 0))
        if state != "complete" or available != 6:
            raise RuntimeError("Janela %s UTC incompleta (%s %s/6); nao auditar parcial" %
                               (bucket, state, available))

    sql = ("SELECT bucket_end,protocol,direction,kind,network,ip,port,"
           "peers,slices,records,detail FROM orby_behavior_long_findings "
           "WHERE horizon=6 AND bucket_end IN (" + marks + ") "
           "AND ((direction='in' AND kind IN ('persistent','distributed')) "
           "OR (direction='out' AND kind IN ('persistent','distributed')))")
    args = tuple(blocks)
    if ip_filter:
        sql += " AND ip=%s"
        args += (ip_filter,)
    candidates = _select(cur, sql + " ORDER BY bucket_end,ip,protocol,port LIMIT %s",
                         args + (MAX_CANDIDATES + 1,))
    if len(candidates) > MAX_CANDIDATES:
        raise RuntimeError("Limite de candidatos ultrapassado; use --ip")
    signatures = defaultdict(dict)
    source_keys = set()
    for bucket, *rest in candidates:
        item = _item(rest)
        if bucket not in blocks:
            raise RuntimeError("Candidato fora da cobertura")
        if (item["direction"], item["kind"]) not in ROLE:
            raise RuntimeError("Tipo direcional nao previsto")
        source = _key(item)
        signature = source + (item["port"],)
        if bucket in signatures[signature]:
            raise RuntimeError("Candidato duplicado na janela")
        signatures[signature][bucket] = item
        source_keys.add(source)
    if len(source_keys) > MAX_SOURCES:
        raise RuntimeError("Mais de %s fontes; use --ip" % MAX_SOURCES)

    # Nao comparar recorrencia entre horas registradas sob politicas
    # diferentes, mesmo que os dois limiares numericos sejam iguais.
    meta = _select(
        cur, "SELECT bucket_end,policy_hash FROM orby_behavior_snapshots "
             "WHERE bucket_end>%s AND bucket_end<=%s "
             "ORDER BY bucket_end LIMIT 25", (start, end))
    expected_hours = {start + timedelta(hours=i) for i in range(1, 25)}
    if (len(meta) != 24 or {at for at, _ in meta} != expected_hours
            or len({hash_ for _, hash_ in meta}) != 1):
        raise RuntimeError(
            "Historico horario 24h ausente ou politica de coleta mudou; "
            "nao comparar blocos com metodologia diferente")
    summary = {key: _snapshot_accumulator() for key in source_keys}
    policy = None
    rows_checked = 0
    for bucket in blocks:
        state, available, rows, thresholds, reason = hist.load(cur, bucket, HOURS)
        if state != "complete" or available != 6:
            raise RuntimeError("Snapshot da janela %s UTC indisponivel: %s. %s" %
                               (bucket, state, reason))
        if policy is not None and thresholds != policy:
            raise RuntimeError("Limiar de comportamento mudou entre blocos; nao comparar")
        policy = thresholds
        rows_checked += len(rows)
        if rows_checked > MAX_SNAPSHOT_ROWS:
            raise RuntimeError("Limite de snapshots excedido; reduza volume/retenha amostra controlada antes de reavaliar")
        for proto, direction, network, src, dst, port, slice_id, records in rows:
            for kind, observed_ip, peer in (
                    ("persistent", src, dst), ("distributed", dst, src)):
                key = (direction, kind, proto, network, observed_ip)
                if key in summary:
                    _snapshot_add(summary[key], port, slice_id, peer, records)

    scan = {}
    scan_data = defaultdict(lambda: {"windows": set(), "kinds": set(), "limited": 0})
    warnings = []
    for proto, window_table, finding_table in (
        ("tcp", "orby_scan_windows", "orby_scan_findings"),
        ("udp", "orby_udp_windows", "orby_udp_findings"),
    ):
        coverage = _scan_coverage(cur, window_table, start, end)
        scan[proto] = {k: v for k, v in coverage.items() if k != "slots"}
        hits, unavailable = _scan_rows(
            cur, finding_table, start, end, coverage, ip_filter=ip_filter)
        if unavailable:
            scan[proto]["status"] = "unavailable"
            scan[proto]["complete"] = False
            warnings.append("Achados scan %s indisponiveis: zero nao significa ausencia." % proto)
        if not coverage["complete"]:
            warnings.append("Cobertura scan %s %s/%s: ausencia de achados nao comprova normalidade." %
                            (proto, coverage["observed"], coverage["expected"]))
        related = [key for key in source_keys if key[2] == proto]
        for hit in hits:
            for key in related:
                matched, limited = _scan_matches(hit, key)
                if matched:
                    scan_data[key]["windows"].add(hit[0])
                    scan_data[key]["kinds"].add(hit[2])
                    scan_data[key]["limited"] += int(limited)

    c2, c2_status = _threat_context(cur, start, end, source_keys)
    if any(v != "available" for v in c2_status.values()):
        warnings.append("Contexto C2 nao disponivel/completo: zero nao prova ausencia.")

    sources = []
    for key in sorted(source_keys):
        direction, kind, proto, network, ip = key
        role = ROLE[(direction, kind)]
        data = summary[key]
        if not data["by_slice"]:
            raise RuntimeError("Achado sem dados de snapshot: %s %s/%s" %
                               (ip, proto, direction))
        chosen = [(port, obs) for (*group, port), obs in signatures.items()
                  if tuple(group) == key]
        chosen.sort()
        candidate_blocks = {bucket for _, obs in chosen for bucket in obs}
        incomplete = sum(
            1 for _, obs in chosen for item in obs.values()
            if not all(x in item for x in ("active_hours", "qualified_hours", "low_volume")))
        peak_qualified = max(
            (item.get("qualified_hours") or 0
             for _, obs in chosen for item in obs.values()), default=0)
        observed_slices = len(data["by_slice"])
        multiport = sum(len(ports) >= 2 for ports in data["by_slice"].values())
        same_peer_multi = sum(len(ports) >= 2
                              for ports in data["by_peer_slice"].values())
        # O alvo/cliente nao eh identificado apenas pelo IP publico de pool.
        scope_origin = "not_local_role"
        scope_label = "IP remoto; nao atribuir a assinante local"
        if role in ("alvo_local", "origem_publica_observada"):
            scope_label = _scope(ip, classifier)
            try:
                scope_origin = classifier.classification_origin(ip) if classifier else "unverified"
            except (AttributeError, TypeError, ValueError):
                scope_origin = "unverified"
        hit = scan_data[key]
        threat_ip = c2.get((direction, ip, proto), set()) if role in (
            "alvo_local", "origem_publica_observada") else set()
        row = {
            "direction": direction, "kind": kind, "protocol": proto, "network": network,
            "ip": ip, "role": role,
            "scope": scope_label, "scope_origin": scope_origin,
            "nat_attribution": "not_performed",
            "public_source_port_known": False,
            "candidate_ports": [p for p, _ in chosen],
            "snapshot_ports": sorted(data["ports"]),
            "candidate_observations": sum(len(obs) for _, obs in chosen),
            "candidate_blocks": len(candidate_blocks),
            "candidate_block_ends": sorted(candidate_blocks),
            "max_qualified_hours": peak_qualified,
            "max_peers": max((i["peers"] for _, obs in chosen for i in obs.values()), default=0),
            "max_slices": max((i["slices"] for _, obs in chosen for i in obs.values()), default=0),
            "metadata_incomplete": incomplete,
            "distinct_remote_peers": len(data["remote"]),
            "observed_slices": observed_slices,
            "multiport_slices": multiport,
            "multiport_percent": round(multiport * 100 / observed_slices, 1),
            "same_peer_multiport_slices": same_peer_multi,
            "sampled_records": data["records"],
            "scan_findings": len(hit["windows"]),
            "scan_kinds": sorted(hit["kinds"]),
            "scan_evidence_limited": hit["limited"],
            "scan_coverage": scan[proto]["status"],
            "c2_listed_remotes": len(threat_ip),
            "c2_context_status": c2_status[direction],
        }
        label, rationale = _classify(row)
        row["review_class"] = label
        row["reason"] = rationale
        row["notification_eligible"] = False
        sources.append(row)
    priority_order = {
        "REVISAO_PRIORITARIA_ENTRADA": 0,
        "CORRELACAO_PARA_REVISAO": 1,
        "CGNAT_AGREGADO": 2,
        "ORIGEM_NAO_CONFIRMADA": 3,
    }
    sources.sort(key=lambda v: (
        priority_order.get(v["review_class"], 9), -v["candidate_blocks"],
        -v["max_qualified_hours"], -v["scan_findings"], v["ip"], v["direction"]))
    warnings.extend((
        "A pre-selecao grava somente achados acima dos limites anteriores; "
        "nao mede falsos negativos nem recall.",
        "Scan, comportamento e inteligencia de fluxos podem compartilhar "
        "NetStream; concordancia nao confirma ataque nem sensor independente.",
        "CGNAT A10/MikroTik/Hillstone exige protocolo, porta PUBLICA de origem, "
        "UTC e mapeamento vigente para atribuir assinante; snapshots nao contem "
        "porta publica de origem.",
        "Contagens de fatias destino/porta NAO sao sessoes abertas nem ataques.",
        "Para estimar precisao, rotular manualmente amostras independentes "
        "e incluir casos sem alerta; nenhum aviso automatico sera enviado."
    ))
    return {
        "start_utc": start, "end_utc": end,
        "blocks_complete": len(blocks), "blocks_expected": BLOCKS,
        "candidate_observations": len(candidates),
        "candidate_signatures": len(signatures), "sources_total": len(sources),
        "snapshot_rows_checked": rows_checked,
        "scan_coverage": scan,
        "c2_context_status": c2_status,
        "sources": sources[:MAX_OUTPUT],
        "sources_truncated": len(sources) > MAX_OUTPUT,
        "warnings": warnings,
        "read_only": True, "alerts_sent": 0, "rules_changed": 0,
    }


def main():
    from .mysql_sink import connection_from_env
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--utc-end", help="Fim da janela YYYY-MM-DDTHH:00:00 UTC")
    p.add_argument("--ip", help="Filtrar IP publico/local ou origem externa")
    p.add_argument("--config", default="/etc/orbymon/bidir.json")
    p.add_argument("--json", action="store_true", help="JSON para avaliacao offline")
    args = p.parse_args()
    try:
        end = _parse_end(args.utc_end) if args.utc_end else None
        _ip_filter(args.ip)
    except ValueError as exc:
        p.error(str(exc))
    classifier = None
    scope_available = False
    try:
        from .bidir_config import read_config, load_profile, build_scopes
        cfg = read_config(args.config)
        classifier = build_scopes(cfg, load_profile(cfg))
        scope_available = True
    except (ValueError, OSError, KeyError):
        pass
    db = connection_from_env(read_timeout=30)
    try:
        with db.cursor() as cur:
            report = audit(cur, end=end, ip_filter=args.ip,
                           classifier=classifier)
        db.rollback()
    finally:
        db.close()
    if not scope_available:
        report["warnings"].insert(0, "Escopos nao verificados no perfil local.")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, default=str))
        return
    print("ORBYFLOW SOC | MATRIZ EXPERIMENTAL SOMENTE LEITURA")
    print("UTC %s a %s cobertura %s/%s | candidatos=%s assinaturas=%s "
          "fontes=%s snapshots=%s" %
          (report["start_utc"], report["end_utc"],
           report["blocks_complete"], report["blocks_expected"],
           report["candidate_observations"], report["candidate_signatures"],
           report["sources_total"], report["snapshot_rows_checked"]))
    for proto, stat in report["scan_coverage"].items():
        print("SCAN %s %s %s/%s" %
              (proto.upper(), stat["status"], stat["observed"], stat["expected"]))
    for x in report["sources"]:
        print("IP=%s %s/%s %s papel=%s escopo=%s "
              "blocos=%d portas=%s fatias_multi=%d/%d peer_multi=%d "
              "scan=%d C2=%d classe=%s" %
              (x["ip"], x["protocol"], x["direction"], x["kind"],
               x["role"], x["scope"], x["candidate_blocks"],
               x["candidate_ports"], x["multiport_slices"], x["observed_slices"],
               x["same_peer_multiport_slices"], x["scan_findings"],
               x["c2_listed_remotes"], x["review_class"]))
    if report["sources_truncated"]:
        print("LIMITE: Exibidas %s fontes; use --ip para detalhar." % MAX_OUTPUT)
    for warning in report["warnings"]:
        print("LIMITE: " + warning)
    print("Nenhum aviso, caso, regra, equipamento ou configuracao alterado.")


if __name__ == "__main__":
    main()
