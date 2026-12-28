"""Gera o dashboard "C2 e botnets" (grafana/dashboards/orbyflow-c2-botnets.json).

Clientes que enviaram trafego para IPs de listas publicas de ameacas (fmn_filters.threat_intel): C2/botnet
(indicador de contato, não diagnóstico de infecção) e IPs de ma reputacao. Mesmo conteudo da pagina "C2 e botnets" do painel.
Fontes: orby_threat_hits, orby_threat_sources, orby_threat_netmap_view.
  python3 grafana/build_c2.py
"""
from __future__ import annotations

import json
from pathlib import Path

from build_cgnat_ports import DS, stat, table

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "grafana" / "dashboards" / "orbyflow-c2-botnets.json"
IP = "${ip:sqlstring}"
WHERE = ("last_seen>=$__timeFrom() AND first_seen<=$__timeTo() AND (%s='' OR cpe_ip=%s OR remote_ip=%s OR public_ip=%s)"
         % (IP, IP, IP, IP))
NETMAP_WHERE = ("last_seen>=$__timeFrom() AND first_seen<=$__timeTo() AND (%s='' OR private_ip=%s OR public_ip=%s OR remote_ip=%s)"
                % (IP, IP, IP, IP))
NETMAP_COLS = ("private_ip AS 'IP privado (candidato)',public_ip AS 'IP público',"
               "public_port AS 'Porta origem pública',remote_ip AS 'Destino listado',"
               "remote_port AS 'Porta destino',UPPER(protocol) AS 'Protocolo',"
               "IF(category='bot','C2/botnet','Reputação') AS 'Categoria',"
               "sources AS 'Listas',NULLIF(malware,'') AS 'Malware',"
               "bytes_est AS 'Volume (estim.)',if_index AS 'ifIndex',"
               "first_seen AS 'Primeiro contato (UTC)',last_seen AS 'Último contato (UTC)',"
               "mapping_effective_utc AS 'NETMAP desde (UTC)'")
COLS = ("NULLIF(cpe_ip,public_ip) AS 'Assinante (se identificado)',public_ip AS 'IP público',NULLIF(pool,'') AS 'Pool',remote_ip AS 'IP listado',"
        "UPPER(CONVERT(protocol USING utf8mb4)) AS 'Protocolo',NULLIF(remote_port,0) AS 'Porta observada',NULLIF(listed_port,0) AS 'Porta do indicador',"
        "sources AS 'Listas',NULLIF(malware,'') AS 'Malware',flows AS 'Fluxos',bytes AS 'Volume (estim.)',"
        "first_seen AS 'Primeiro contato (UTC)',last_seen AS 'Último contato (UTC)'")


def at(panel, y, x=0, w=24, h=None):
    panel["gridPos"].update({"y": y, "x": x, "w": w})
    if h:
        panel["gridPos"]["h"] = h
    return panel


def bytes_col(panel):
    panel["fieldConfig"]["overrides"].append({"matcher": {"id": "byName", "options": "Volume (estim.)"},
                                              "properties": [{"id": "unit", "value": "decbytes"}]})
    return panel


def build():
    red = [{"value": None, "color": "green"}, {"value": 1, "color": "red"}]
    orange = [{"value": None, "color": "green"}, {"value": 1, "color": "orange"}]
    bot = bytes_col(table(5, "Origens com contato a IP listado como C2",
                          "SELECT " + COLS + " FROM orby_threat_hits WHERE category='bot' AND " + WHERE +
                          " ORDER BY last_seen DESC LIMIT 500", 5, 10,
                          "Contato amostrado com IP listado como C2. A lista é um indicador, não uma prova de infecção. "
                          "A identificação do assinante depende da correlação NAT. Alertas no Telegram por par/dia."))
    rep = bytes_col(table(6, "Origens com contato a IP de má reputação",
                          "SELECT " + COLS + " FROM orby_threat_hits WHERE category='reputacao' AND " + WHERE +
                          " ORDER BY bytes DESC LIMIT 500", 15, 10,
                          "IP em listas de varredura, spam ou rede criminosa (IPsum, Spamhaus DROP...). Vale olhar, "
                          "nem sempre é infecção."))
    netmap = bytes_col(table(11, "NETMAP: IP privado e porta pública de origem",
                             "SELECT " + NETMAP_COLS + " FROM orby_threat_netmap_view WHERE " + NETMAP_WHERE +
                             " ORDER BY last_seen DESC LIMIT 500", 10, 12,
                             "Atribuição candidata de NETMAP vigente com porta pública observada no Huawei. "
                             "Não confirma contrato e não informa a porta privada. Sem histórico anterior automático."))
    p = [
        at(stat(1, "Origens com contato a IP listado como C2", "SELECT COUNT(DISTINCT cpe_ip) AS value FROM orby_threat_hits "
                "WHERE category='bot' AND " + WHERE, 0, 6, "none", red,
                "IPs privados resolvidos ou IPs públicos observados, não contagem de assinantes. Contato amostrado com indicador, não comprovação de infecção."),
           0, 0, 6),
        at(stat(2, "IPs listados como C2 contactados", "SELECT COUNT(DISTINCT remote_ip) AS value FROM orby_threat_hits WHERE "
                "category='bot' AND " + WHERE, 6, 6, "none", red), 0, 6, 6),
        at(stat(3, "Origens com contato a IP de má reputação", "SELECT COUNT(DISTINCT cpe_ip) AS value FROM "
                "orby_threat_hits WHERE category='reputacao' AND " + WHERE, 12, 6, "none", orange), 0, 12, 6),
        at(stat(4, "Listas com falha", "SELECT COUNT(*) AS value FROM orby_threat_sources WHERE status<>'ok'", 18, 6,
                "none", orange, "Lista que não baixou na última tentativa (a cópia anterior continua valendo). "
                "ThreatFox sem Auth-Key aparece aqui."), 0, 18, 6),
        at(stat(12, "F4/NAT: IPs privados com C2",
                "SELECT COUNT(DISTINCT cpe_ip) AS value FROM orby_threat_hits WHERE scope='cgnat_pool' AND cpe_ip<>public_ip AND cpe_ip<>'' AND public_ip<>'' AND category='bot' AND " + WHERE,
                0, 6, "none", orange, "IPs privados distintos com scope cgnat_pool e correlação NAT no F4; não equivale a contratos nem confirma infecção. Não soma NETMAP."), 5, 0, 6),
        at(stat(13, "F4/NAT: IPs privados com má reputação",
                "SELECT COUNT(DISTINCT cpe_ip) AS value FROM orby_threat_hits WHERE scope='cgnat_pool' AND cpe_ip<>public_ip AND cpe_ip<>'' AND public_ip<>'' AND category='reputacao' AND " + WHERE,
                6, 6, "none", orange, "IPs privados distintos com scope cgnat_pool e correlação NAT no F4; não equivale a contratos nem confirma infecção. Não soma NETMAP."), 5, 6, 6),
        at(stat(9, "NETMAP: IPs privados com C2",
                "SELECT COUNT(DISTINCT private_ip) AS value FROM orby_threat_netmap_view "
                "WHERE category='bot' AND " + NETMAP_WHERE, 12, 6, "none", red,
                "Somente evidência NETMAP. Zero não indica ausência de contatos F4/NAT."), 5, 12, 6),
        at(stat(10, "NETMAP: IPs privados com má reputação",
                "SELECT COUNT(DISTINCT private_ip) AS value FROM orby_threat_netmap_view "
                "WHERE category='reputacao' AND " + NETMAP_WHERE, 18, 6, "none", orange,
                "Somente evidência NETMAP. Zero não indica ausência de contatos F4/NAT."), 5, 18, 6),
        netmap,
        at(bot, 22, 0, 24, 10),
        at(rep, 32, 0, 24, 10),
        at(table(7, "Famílias informadas pelas listas",
                 "SELECT COALESCE(NULLIF(malware,''),'(sem família informada)') AS 'Malware',COUNT(DISTINCT cpe_ip) AS "
                 "'Origens',COUNT(DISTINCT remote_ip) AS 'IPs de C2',MAX(last_seen) AS 'Último contato (UTC)' FROM "
                 "orby_threat_hits WHERE category='bot' AND " + WHERE + " GROUP BY 1 ORDER BY 2 DESC LIMIT 30", 25, 8),
           42, 0, 12, 8),
        at(table(8, "Listas",
                 "SELECT label AS 'Lista',IF(category='bot','C2/botnet','reputação') AS 'Categoria',status AS "
                 "'Situação',last_ok AS 'Última atualização (UTC)',entries AS 'Entradas',NULLIF(error,'') AS 'Erro' "
                 "FROM orby_threat_sources ORDER BY category,label", 25, 8,
                 "Configuração e Auth-Key do ThreatFox: painel web > Investigação > C2 e botnets."), 42, 12, 12, 8),
    ]
    var = {"type": "textbox", "name": "ip", "label": "IP (privado, público ou listado)", "query": "",
           "current": {"text": "", "value": ""}, "hide": 0, "skipUrlSync": False}
    return {"id": None, "uid": "orbyflow-c2-botnets", "title": "C2 e botnets",
            "description": "C2 e reputação: evidência NETMAP de IP privado candidato com porta pública observada. "
                           "Resumos legados F4/A10 permanecem separados. O NetStream é amostrado: contato curto só aparece "
                           "quando algum pacote cai na amostra.",
            "tags": ["orbyflow", "seguranca", "botnet", "c2"], "editable": True, "schemaVersion": 41, "version": 1,
            "graphTooltip": 1, "links": [], "liveNow": False, "timezone": "utc",
            "time": {"from": "now-7d", "to": "now"}, "refresh": "5m", "fiscalYearStartMonth": 0,
            "timepicker": {"refresh_intervals": ["5m", "15m", "1h"]},
            "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                                      "enable": True, "hide": True, "iconColor": "rgba(0, 211, 255, 1)",
                                      "name": "Annotations & Alerts", "type": "dashboard"}]},
            "templating": {"list": [var]}, "panels": p}


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(OUT.name)
