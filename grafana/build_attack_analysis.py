"""Gera o dashboard "Análise de ataques" (grafana/dashboards/orbyflow-analise-ataques.json).

Vetores identificados pela análise automática (fmn_filters.attack_analysis), quem mais ataca (redes de origem),
quem mais é atacado, ataques analisados um a um e os clientes suspeitos (ataques originados, C2/botnet,
IPs de má reputação e abuso de portas NAT somados numa pontuação).
Fontes: orby_attack_analysis, orby_attack_events, orby_threat_hits.
  python3 grafana/build_attack_analysis.py
"""
from __future__ import annotations

import json
from pathlib import Path

from build_cgnat_ports import series, stat, table

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "grafana" / "dashboards" / "orbyflow-analise-ataques.json"
DIR = "('${sentido}'='all' OR %sdirection='${sentido}')"
SENT = "IF(%sdirection='in','recebido','originado')"


def at(panel, y, x=0, w=24, h=None):
    panel["gridPos"].update({"y": y, "x": x, "w": w})
    if h:
        panel["gridPos"]["h"] = h
    return panel


def units(panel, mapping):
    for col, unit in mapping.items():
        panel["fieldConfig"]["overrides"].append({"matcher": {"id": "byName", "options": col},
                                                  "properties": [{"id": "unit", "value": unit}]})
    return panel



# Todas as ocorrencias usam orby_attack_events como fonte principal: o analisador
# detalhado trabalha com detection='flow' e 'filter' (com IP). Nao ocultar NAT
# em telas vazias quando nao ha linhas em orby_attack_analysis.
EVENTS_SQL = """SELECT
e.event_time AS 'Quando (UTC)',
CASE e.detection WHEN 'flow' THEN 'NetFlow (estimado)' WHEN 'filter' THEN 'Filtro de trafego'
 WHEN 'nat' THEN 'Contador NAT A10' ELSE e.detection END AS 'Origem',
IF(e.direction='in','recebido','originado') AS 'Sentido',
IF(e.subscriber_ip<>'',e.subscriber_ip,e.local_ip) AS 'Alvo / assinante',
e.local_ip AS 'IP publico/local',e.pool AS 'Pool',
e.rule_name AS 'Regra',e.severity AS 'Severidade',
CASE WHEN a.event_id IS NULL AND e.detection='nat' THEN 'Anomalia NAT (nao confirma ataque)'
 WHEN a.event_id IS NULL AND e.detection='filter' AND e.local_ip='' THEN 'Filtro disparado (sem IP para analisar)'
 WHEN a.event_id IS NULL AND e.detection='filter' THEN 'Filtro disparado (analise pendente)'
 WHEN a.event_id IS NULL THEN 'Analise de vetor pendente'
 ELSE a.vector END AS 'Vetor / evidencia',
CASE WHEN e.detection='nat' THEN 'Contadores A10; requer correlacao'
 WHEN a.event_id IS NULL AND e.detection='filter' AND e.local_ip='' THEN 'Filtro sem IP (relatorio por porta/protocolo)'
 WHEN a.event_id IS NULL THEN 'Sem analise detalhada'
 WHEN a.vector LIKE 'Sem arquivos de fluxo%' THEN 'Sem arquivos NetFlow da janela'
 WHEN a.vector LIKE '%falhou:%' THEN 'Analise com erro'
 ELSE 'Analise complementar disponivel' END AS 'Estado',
e.protocol AS 'Protocolo',NULLIF(e.local_port,0) AS 'Porta local',
NULLIF(e.remote_port,0) AS 'Porta remota',
NULLIF(e.remote_ips,0) AS 'Remotos (amostra)',
NULLIF(e.pps,0) AS 'Pacotes/s (est.)',
NULLIF(e.mbps*1000000,0) AS 'Taxa (est.)',
IF(a.top_asn>0,CONCAT('AS',a.top_asn,' ',a.top_asn_name),'') AS 'ASN (amostra)',
JSON_VALUE(e.details,'$.minutes') AS 'Janela (min)',
e.event_id AS 'ID evento'
FROM orby_attack_events e LEFT JOIN orby_attack_analysis a ON a.event_id=e.event_id
WHERE $__timeFilter(e.event_time) AND __DIRECTION__
ORDER BY e.event_time DESC LIMIT 300"""

NAT_EVIDENCE_SQL = """SELECT
e.event_time AS 'Quando (UTC)',e.subscriber_ip AS 'Assinante (IP privado)',
e.rule_name AS 'Regra',e.severity AS 'Severidade',
CAST(JSON_VALUE(e.details,'$.minutes') AS UNSIGNED) AS 'Minutos consecutivos',
CAST(JSON_VALUE(e.details,'$.allocs_per_min') AS UNSIGNED) AS 'Pico alocacoes/min',
CAST(JSON_VALUE(e.details,'$.active_ports') AS UNSIGNED) AS 'Portas ativas (estim.)',
CAST(JSON_VALUE(e.details,'$.thresholds.min_allocs_per_min') AS UNSIGNED) AS 'Limite alocacoes/min',
CAST(JSON_VALUE(e.details,'$.thresholds.min_active_ports') AS UNSIGNED) AS 'Limite portas ativas',
JSON_EXTRACT(e.details,'$.minute_samples') AS 'Evidencia por minuto (UTC)',
JSON_EXTRACT(e.details,'$.top_portas') AS 'Destinos (NetFlow amostrado)',
JSON_EXTRACT(e.details,'$.public_ips') AS 'IPs publicos (NetFlow)',
e.event_id AS 'ID evento'
FROM orby_attack_events e WHERE e.detection='nat' AND $__timeFilter(e.event_time)
ORDER BY e.event_time DESC LIMIT 200"""


NO_VECTOR = ("Nenhum ataque com vetor analisado no período. Aqui só entram detecções por fluxo (NetFlow) e "
             "alarmes por filtro com IP; anomalias de portas NAT do A10 aparecem só nas tabelas de baixo.")


def build():
    orange = [{"value": None, "color": "green"}, {"value": 1, "color": "orange"}]
    red = [{"value": None, "color": "green"}, {"value": 1, "color": "red"}]
    by_vector = series(6, "Detecções por vetor (por hora)",
                       "SELECT $__timeGroupAlias(a.event_time,'1h'),a.main_vector AS metric,COUNT(*) AS value FROM "
                       "orby_attack_analysis a WHERE $__timeFilter(a.event_time) AND " + DIR % "a." +
                       " GROUP BY 1,2 ORDER BY 1", 5, "none",
                       "Vetor identificado nos fluxos brutos de cada detecção (porta real, flags TCP, tamanho do pacote).")
    by_vector["fieldConfig"]["defaults"]["noValue"] = NO_VECTOR
    by_vector["fieldConfig"]["defaults"]["custom"].update({"drawStyle": "bars", "fillOpacity": 70,
                                                           "stacking": {"mode": "normal", "group": "A"}})
    p = [
        at(stat(1, "Ataques recebidos (detecções)", "SELECT COUNT(*) AS value FROM orby_attack_events WHERE "
                "direction='in' AND detection IN ('flow','filter') AND $__timeFilter(event_time)", 0, 6, "none", orange),
           0, 0, 6),
        at(stat(2, "Ataques originados por clientes", "SELECT COUNT(*) AS value FROM orby_attack_events WHERE "
                "direction='out' AND detection IN ('flow','filter') AND $__timeFilter(event_time)", 6, 6, "none", red),
           0, 6, 6),
        at(stat(3, "IPs nossos atacados", "SELECT COUNT(DISTINCT local_ip) AS value FROM orby_attack_events WHERE "
                "direction='in' AND $__timeFilter(event_time)", 12, 6), 0, 12, 6),
        at(stat(4, "Maior ataque recebido", "SELECT MAX(mbps)*1000000 AS value FROM orby_attack_events WHERE "
                "direction='in' AND $__timeFilter(event_time)", 18, 6, "bps"), 0, 18, 6),
        by_vector,
        units(at(table(7, "Vetores no período",
                       "SELECT a.main_vector AS 'Vetor'," + SENT % "a." + " AS 'Sentido',COUNT(*) AS 'Detecções',"
                       "COUNT(DISTINCT a.local_ip) AS 'Alvos',MAX(e.mbps)*1000000 AS 'Pico',ROUND(AVG(a.bytes_per_packet)) "
                       "AS 'Bytes/pacote (média)',MAX(a.block_ips_hit) AS 'IPs do /24 (máx)' FROM orby_attack_analysis a "
                       "LEFT JOIN orby_attack_events e ON e.event_id=a.event_id WHERE $__timeFilter(a.event_time) AND " +
                       DIR % "a." + " GROUP BY 1,2 ORDER BY 3 DESC LIMIT 50", 13, 9,
                       "IPs do /24 = quantos IPs do mesmo bloco receberam o mesmo vetor na mesma janela (carpet "
                       "bombing quando são muitos)."), 13, 0, 12, 9), {"Pico": "bps"}),
        at(table(8, "Redes que mais atacam (origem dos ataques recebidos)",
                 "SELECT CONCAT('AS',a.top_asn) AS 'ASN',MAX(a.top_asn_name) AS 'Nome',MAX(a.top_country) AS 'País',"
                 "COUNT(*) AS 'Detecções',COUNT(DISTINCT a.local_ip) AS 'Alvos',GROUP_CONCAT(DISTINCT a.main_vector "
                 "ORDER BY a.main_vector SEPARATOR ', ') AS 'Vetores' FROM orby_attack_analysis a WHERE "
                 "a.direction='in' AND a.top_asn>0 AND $__timeFilter(a.event_time) GROUP BY a.top_asn ORDER BY 4 DESC "
                 "LIMIT 30", 13, 9, "Rede (ASN) com mais volume em cada ataque recebido. Em amplificação são os "
                 "refletores (servidores abertos), não o atacante real."), 13, 12, 12, 9),
        units(at(table(9, "IPs nossos mais atacados",
                       "SELECT e.local_ip AS 'IP',MAX(e.pool) AS 'Pool',COUNT(*) AS 'Detecções',MAX(e.mbps)*1000000 AS "
                       "'Pico',GROUP_CONCAT(DISTINCT COALESCE(a.main_vector,e.rule_name) ORDER BY 1 SEPARATOR ', ') AS "
                       "'Vetores',MAX(e.event_time) AS 'Último (UTC)' FROM orby_attack_events e LEFT JOIN "
                       "orby_attack_analysis a ON a.event_id=e.event_id WHERE e.direction='in' AND "
                       "$__timeFilter(e.event_time) GROUP BY e.local_ip ORDER BY 3 DESC LIMIT 30", 22, 9),
                 22, 0, 12, 9), {"Pico": "bps"}),
        units(at(table(10, "Clientes suspeitos (pontuação)",
                       "SELECT ent AS 'Cliente',SUM(o) AS 'Ataques originados',SUM(c) AS 'Contatos C2',SUM(r) AS "
                       "'Má reputação',SUM(n) AS 'Alertas NAT',SUM(o)*3+SUM(c)*5+SUM(r)+SUM(n)*2 AS 'Pontuação',"
                       "MAX(t) AS 'Último (UTC)' FROM ("
                       "SELECT IF(subscriber_ip<>'',subscriber_ip,local_ip) AS ent,COUNT(*) AS o,0 AS c,0 AS r,0 AS n,"
                       "MAX(event_time) AS t FROM orby_attack_events WHERE direction='out' AND detection IN "
                       "('flow','filter') AND $__timeFilter(event_time) GROUP BY 1 "
                       "UNION ALL SELECT IF(subscriber_ip<>'',subscriber_ip,local_ip),0,0,0,COUNT(*),MAX(event_time) "
                       "FROM orby_attack_events WHERE detection='nat' AND $__timeFilter(event_time) GROUP BY 1 "
                       "UNION ALL SELECT cpe_ip,0,COUNT(*),0,0,MAX(last_seen) FROM orby_threat_hits WHERE "
                       "category='bot' AND last_seen>=$__timeFrom() GROUP BY 1 "
                       "UNION ALL SELECT cpe_ip,0,0,COUNT(*),0,MAX(last_seen) FROM orby_threat_hits WHERE "
                       "category='reputacao' AND last_seen>=$__timeFrom() GROUP BY 1) x GROUP BY ent ORDER BY 6 DESC "
                       "LIMIT 50", 22, 9,
                       "Soma dos sinais de equipamento infectado ou abusivo por cliente (assinante do CGNAT ou IP "
                       "dedicado): ataque originado vale 3, contato com C2 vale 5, alerta de NAT vale 2, IP de má "
                       "reputação vale 1. Primeiros da lista = candidatos a contato do suporte."),
                 22, 12, 12, 9), {}),
        units(at(table(11, "Ocorrências e evidências (inclui eventos não analisados)",
                       EVENTS_SQL.replace("__DIRECTION__", DIR % "e."),
                       31, 11,
                       "Uma linha por evento detectado, inclusive filtros e NAT. "
                       "NAT elevado e um sinal operacional, nao prova de ataque. "
                       "NetFlow e amostrado; 'sem analise' significa que o vetor nao foi confirmado."),
                 31, h=11), {"Taxa (est.)": "bps"}),
        at(table(12, "CGNAT A10: justificativa dos alertas e limites por minuto",
                 NAT_EVIDENCE_SQL, 42, 10,
                 "Alocacoes/min e portas estimadas abertas, por IP privado. "
                 "Limites e amostras por minuto so aparecem para eventos gravados apos esta atualizacao. "
                 "Um alarme NAT e um indicio de abuso ou saturacao, NAO um ataque confirmado."),
           42, h=10),
    ]
    var = {"type": "custom", "name": "sentido", "label": "Sentido",
           "query": "Todos : all,Recebidos : in,Originados : out",
           "options": [{"text": "Todos", "value": "all", "selected": True},
                       {"text": "Recebidos", "value": "in", "selected": False},
                       {"text": "Originados", "value": "out", "selected": False}],
           "current": {"text": "Todos", "value": "all"}, "hide": 0, "multi": False, "includeAll": False,
           "skipUrlSync": False}
    for panel in p:
        if panel.get("id") in (7, 8):
            panel["fieldConfig"]["defaults"]["noValue"] = NO_VECTOR
    return {"id": None, "uid": "orbyflow-analise-ataques", "title": "Análise de ataques",
            "description": "Vetores identificados automaticamente em cada ataque, redes de origem, IPs mais atacados "
                           "e clientes suspeitos.",
            "tags": ["orbyflow", "ataques", "analise"], "editable": True, "schemaVersion": 41, "version": 1,
            "graphTooltip": 1, "links": [], "liveNow": False, "timezone": "browser",
            "time": {"from": "now-7d", "to": "now"}, "refresh": "5m", "fiscalYearStartMonth": 0,
            "timepicker": {"refresh_intervals": ["1m", "5m", "15m"]},
            "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                                      "enable": True, "hide": True, "iconColor": "rgba(0, 211, 255, 1)",
                                      "name": "Annotations & Alerts", "type": "dashboard"}]},
            "templating": {"list": [var]}, "panels": p}


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(OUT.name)
