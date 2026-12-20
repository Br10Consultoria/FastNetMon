"""Correlacao passiva de achados de varredura com assinantes de pool CGNAT.

Fontes: achado TCP/UDP (amostrado, limitado a 50 destinos no JSON) e
orby_flow_minute (subscriber_ip resolvido pelo A10 na ingestao).
A associacao e um CANDIDATO de observacao, nao identificacao forense:
o rollup conserva minutos, nao portas publicas de origem nem timestamps
individuais. Nunca atribuir portas zeradas a um unico assinante.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import ip_address
from .bidir_config import build_scopes, keep_port_set

MAX_WINDOWS = 3
MAX_EVIDENCE = 50
MAX_SUBSCRIBERS = 30

def _ip(value):
    try:
        return str(ip_address(str(value)))
    except ValueError:
        return None

def _event_ips(detail, port):
    if not isinstance(detail, dict):
        return [], False
    raw = detail.get("evidence")
    if not isinstance(raw, list):
        return [], False
    ips = []
    for event in raw[:MAX_EVIDENCE]:
        if not isinstance(event, dict):
            continue
        try:
            dest_port = int(event.get("dst_port", -1))
        except (ValueError, TypeError):
            continue
        if dest_port != port:
            continue
        ip = _ip(event.get("dst_ip", ""))
        if ip and ip not in ips:
            ips.append(ip)
    return ips, len(raw)>MAX_EVIDENCE or bool(detail.get("truncated"))

def candidate_windows(q, key, events, cfg, profile, protocol="tcp"):
    """Retorna estado explícito e candidatos por janela, sem alterar dados.

    Retorna apenas para ocorrencias horizontais de saida de POOL CGNAT.
    Limita a três janelas e até 50 destinos distintos já registrados no JSON.
    """
    ip, direction, kind, target = key
    scope = build_scopes(cfg, profile).classify(ip)
    output = {"scope": scope[0], "pool": scope[1], "state": "not_applicable",
              "reason": "", "windows": [], "incomplete": False}
    if scope[0] != "cgnat_pool" or direction != "out":
        output["reason"] = ("O endereço não é pool CGNAT de saída; não presumir "
                            "a existência de IP privado do A10.")
        return output
    if protocol not in ("tcp", "udp") or kind != "horizontal":
        output["reason"] = "Correlação por assinante disponível apenas para achados horizontais TCP/UDP."
        return output
    try:
        port = int(target)
        if not 1 <= port <= 65535:
            raise ValueError()
    except (ValueError, TypeError):
        output.update(state="invalid",reason="Porta do achado inválida.")
        return output
    if port not in keep_port_set(cfg):
        output.update(state="port_collapsed",reason=(
            f"A porta remota {port} foi consolidada como 0 em orby_flow_minute. "
            "Este relatório não atribui assinantes sem a porta preservada. "
            "Para atribuição forense consulte os arquivos nfcapd originais, "
            "a porta pública de origem e o histórico NAT A10 no horário."))
        return output
    for entry in events[:MAX_WINDOWS]:
        bucket_end, destinations, ports, records, detail = entry
        if not isinstance(bucket_end, datetime):
            output["incomplete"] = True
            continue
        ips, truncated = _event_ips(detail, port)
        item = {"end": bucket_end, "destination_evidence": len(ips),
                "truncated": truncated, "candidates": [], "unresolved_records": 0,
                "error": "", "limited": False}
        output["windows"].append(item)
        if not ips:
            item["error"] = "Sem destinos com porta correspondente na evidência limitada."
            output["incomplete"] = True
            continue
        start = bucket_end - timedelta(minutes=10)
        ph = ",".join(["%s"]*len(ips))
        source = cfg.get("source", "huawei")
        sql = ("SELECT subscriber_ip,COUNT(DISTINCT remote_ip),SUM(flows),"
               "MIN(bucket_utc),MAX(bucket_utc) FROM orby_flow_minute "
               "FORCE INDEX (ix_flow_local_time) "
               "WHERE source=%s AND direction='out' AND scope='cgnat_pool' "
               "AND local_ip=%s AND protocol=%s AND remote_port=%s "
               "AND bucket_utc>=%s AND bucket_utc<%s "
               "AND remote_ip IN ("+ph+") "
               "GROUP BY subscriber_ip ORDER BY SUM(flows) DESC LIMIT %s")
        params=(source,ip,protocol,port,start,bucket_end,*ips,MAX_SUBSCRIBERS+2)
        try:
            rows=q("SET STATEMENT max_statement_time=2 FOR "+sql,params)
        except Exception:
            item["error"] = "Consulta ao rollup indisponível/limitada; sem conclusão."
            output["incomplete"] = True
            continue
        if len(rows)>MAX_SUBSCRIBERS+1:
            item["limited"] = True
            output["incomplete"] = True
        for subscriber, destinations_count, flow_records, first, last in rows[:MAX_SUBSCRIBERS+1]:
            count=int(flow_records or 0)
            if not subscriber:
                item["unresolved_records"] += count
                output["incomplete"] = True
                continue
            addr=_ip(subscriber)
            if not addr:
                item["error"] = "Subscriber IP inválido no rollup; consulte saúde da coleta."
                output["incomplete"] = True
                continue
            if len(item["candidates"]) >= MAX_SUBSCRIBERS:
                item["limited"] = True
                output["incomplete"] = True
                continue
            item["candidates"].append({"ip":addr, "destinations":int(destinations_count or 0),
                                       "sampled_records":count, "first":first, "last":last})
        if truncated or item["limited"]:
            output["incomplete"] = True
    output["state"] = "candidates" if any(x["candidates"] for x in output["windows"]) else "unresolved"
    output["reason"] = ("Candidatos originados do rollup do Huawei com IP privado correlacionado pelo A10. "
                        "Os valores são registros amostrados por minuto, filtrados pela porta e pelos "
                        "destinos presentes no achado. Sem IP:porta pública e timestamp exatos, "
                        "não há identificação forense inequívoca.")
    return output
