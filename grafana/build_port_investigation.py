"""Dashboard de portas Huawei, com prefixos e bordas do cadastro atual."""
import argparse,copy,json
from pathlib import Path
from build_asn_groups import MY,CH,target
from build_transit_networks import groups_for,contains,variable
from fmn_filters import ip_class
from fmn_filters.bidir_config import read_config,load_profile
from organize_dashboards import validated_admin_url
ROOT=Path(__file__).resolve().parents[1]

def traffic_filters(ch):
    variables, where = [], ""
    for side, label in (("src", "origem"), ("dst", "destino")):
        for suffix, title, choices in (("_class", "Tipo", ip_class.CHOICES), ("_family", "Família", ip_class.FAMILIES)):
            name = side + suffix
            variables.append(variable(name, f"{title} de {label} (tráfego)",
                                                     [(v,k) for k,v in choices.items()]))
            value = "$" + "{" + name + ":sqlstring}"
            expr = ip_class.expression(side + "_ip", ch, suffix == "_family")
            where += f" AND ({value}='all' OR {expr}={value})"
    return variables, where

def build(ch,cfg,profile,admin_url=""):
    admin_url=validated_admin_url(admin_url)
    ds=CH if ch else MY
    groups=groups_for(cfg,profile)
    d=json.loads((ROOT/"grafana"/"dashboards"/"orbyflow-huawei-live.json").read_text())
    series_template=next(p for p in d["panels"] if p["type"]=="timeseries")
    table_template=next(p for p in d["panels"] if p["title"]=="Top portas TCP/UDP")
    d.update(uid="orbyflow-portas-scans",title="Portas, scans e investigação",description="Tráfego observado nas bordas Huawei. Tipo e família filtram os seis painéis de tráfego. Achados e cobertura dos detectores são independentes.",editable=False,version=1,refresh="1m",time={"from":"now-1h","to":"now"},panels=[])
    d["templating"]={"list":[variable("sentido","Sentido",[("Saída","out"),("Entrada","in")]),variable("rede","Rede",[("Todas monitoradas","all")]+[(n,str(i)) for i,(n,_) in enumerate(groups)]),variable("proto","Protocolo",[("TCP + UDP","all"),("TCP","tcp"),("UDP","udp")]),{"type":"textbox","name":"porta","label":"Porta destino (all ou número)","query":"all","current":{"text":"all","value":"all"},"hide":0,"skipUrlSync":False}]}
    for name,label in (("src_ip","IP origem (vazio = todos)"),("dst_ip","IP destino (vazio = todos)"),("iface","ifIndex entrada/saída (vazio = todos)")):
        d["templating"]["list"].append({"type":"textbox","name":name,"label":label,"query":"","current":{"text":"","value":""},"hide":0,"skipUrlSync":False})
    pred=[]
    for direction,col,face,iface in (("in","dst_ip",0,"input_if"),("out","src_ip",1,"output_if")):
        ids=cfg["observation_ifindexes"].get(direction,[])
        if cfg.get("source")!="huawei" or not ids or not groups: continue
        if any(type(x) is not int or x<=0 for x in ids): raise ValueError("ifIndex inválido")
        scopes=[]
        for i,(_,cidrs) in enumerate(groups):
            scopes.append("((${rede:sqlstring}='all' OR ${rede:sqlstring}='%d') AND (%s))"%(i," OR ".join(contains(ch,col,n) for n in cidrs)))
        pred.append("(${sentido:sqlstring}='%s' AND netflow_direction=%d AND %s IN (%s) AND (%s))"%(direction,face,iface,",".join(map(str,ids))," OR ".join(scopes)))
    proto="CASE WHEN protocol IN ('tcp','6') THEN 'tcp' ELSE 'udp' END"
    cast="toString(dst_port)" if ch else "CAST(dst_port AS CHAR)"
    where=(" FROM orby_ip_pairs_minute WHERE source='huawei' AND $__timeFilter(bucket_utc) AND dst_port>0 AND protocol IN ('tcp','6','udp','17') AND ("+(" OR ".join(pred) or "1=0")+") AND (${proto:sqlstring}='all' OR "+proto+"=${proto:sqlstring}) AND (${porta:sqlstring}='all' OR "+cast+"=${porta:sqlstring})")
    iface_cast=lambda col: "toString("+col+")" if ch else "CAST("+col+" AS CHAR)"
    where+=" AND (${src_ip:sqlstring}='' OR src_ip=${src_ip:sqlstring}) AND (${dst_ip:sqlstring}='' OR dst_ip=${dst_ip:sqlstring})"
    where+=" AND (${iface:sqlstring}='' OR "+iface_cast("input_if")+"=${iface:sqlstring} OR "+iface_cast("output_if")+"=${iface:sqlstring})"
    variables, extra = traffic_filters(ch)
    d["templating"]["list"].extend(variables)
    where += extra
    if not ch:
        where=where.replace("$__timeFilter(bucket_utc)","bucket_utc >= TIMESTAMPADD(SECOND,$__unixEpochFrom(),'1970-01-01 00:00:00') AND bucket_utc <= TIMESTAMPADD(SECOND,$__unixEpochTo(),'1970-01-01 00:00:00')")
    cutoff="toStartOfMinute(now('UTC') - INTERVAL 3 MINUTE)" if ch else "DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL 3 MINUTE,'%Y-%m-%d %H:%i:00')"
    where+=" AND bucket_utc < "+cutoff
    bucket="toStartOfMinute(bucket_utc) AS time" if ch else "TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',bucket_utc) AS time"
    span="greatest(1,dateDiff('second',$__fromTime,least($__toTime,"+cutoff+")))" if ch else "GREATEST(1,LEAST($__unixEpochTo(),TIMESTAMPDIFF(SECOND,\'1970-01-01 00:00:00\',"+cutoff+"))-$__unixEpochFrom())"
    def add(title,sql,graph=False,unit=None,source=ds):
        p=copy.deepcopy(series_template if graph else table_template)
        idx=len(d["panels"])
        p.update(id=idx+1,title=title,description="Dados observados; amostragem e retenção limitam a cobertura.",gridPos={"x":0,"y":sum(x["gridPos"]["h"] for x in d["panels"]),"w":24,"h":9 if graph else 14},datasource=source,targets=target(source,sql,graph))
        p["fieldConfig"]["overrides"]=[]
        if unit: p["fieldConfig"]["defaults"]["unit"]=unit
        elif not graph: p["fieldConfig"]["defaults"].pop("unit",None)
        defaults=p["fieldConfig"]["defaults"]
        defaults["color"]={"mode":"palette-classic"}
        if graph:
            defaults["custom"].update(fillOpacity=8,gradientMode="none",lineInterpolation="linear")
            p["options"]["legend"]["calcs"]=["mean","max"]
            for name,col in (("tcp","#5794F2"),("udp","#FF9830")):
                p["fieldConfig"]["overrides"].append({"matcher":{"id":"byRegexp","options":"(^| )"+name+"$"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":col}}]})
        else:
            defaults["custom"]["cellOptions"]={"type":"auto"}
            p["options"].update(enablePagination=True,cellHeight="sm",zebraStriping=True)
            for name,width in (("Nome_entrada",310),("Nome_saida",310),("Nome",260),("IP",180),("Fim (UTC)",190)):
                p["fieldConfig"]["overrides"].append({"matcher":{"id":"byName","options":name},"properties":[{"id":"custom.width","value":width}]})
        # Links de leitura: URL configurada explicitamente no servidor, sem
        # executar consulta GET automaticamente no painel administrativo.
        if admin_url and not graph:
            query = None
            field = None
            if title == "Ranking de portas de destino":
                field = "Porta"
                query = 'dst_port=${__value.raw}&proto=${__data.fields["Protocolo"]}'
            elif title == "Ranking de IPs de origem":
                field = "IP"
                query = 'ip=${__value.raw}&side=src'
            elif title == "Ranking de IPs de destino":
                field = "IP"
                query = 'ip=${__value.raw}&side=dst'
            elif title in ("Achados TCP globais recentes — filtros aplicados",
                          "Candidatos UDP recentes — filtros aplicados"):
                field = "Origem"
                query = 'ip=${__value.raw}&side=src'
            if query:
                url = admin_url + "/analise?" + query + "&from_ms=${__from}&to_ms=${__to}"
                p["fieldConfig"]["overrides"].append({
                    "matcher": {"id": "byName", "options": field},
                    "properties": [{"id": "links", "value": [{
                        "title": "Preparar investigação no Admin",
                        "url": url, "targetBlank": True,
                    }]}],
                })
        d["panels"].append(p)
    add("Taxa por protocolo — bps","SELECT "+bucket+","+proto+" AS metric,SUM(total_bytes)*8/60 AS value"+where+" GROUP BY 1,2 ORDER BY 1",True,"bps")
    add("Pacotes por segundo — protocolo","SELECT "+bucket+","+proto+" AS metric,SUM(total_packets)/60 AS value"+where+" GROUP BY 1,2 ORDER BY 1",True,"pps")
    add("Ranking de portas de destino","SELECT "+proto+" AS Protocolo,dst_port AS Porta,SUM(total_bytes)*8/"+span+"/1e6 AS Mbps,SUM(total_packets)/"+span+" AS PPS,SUM(flow_records) AS Registros,COUNT(DISTINCT src_ip) AS Origens,COUNT(DISTINCT dst_ip) AS Destinos"+where+" GROUP BY 1,2 ORDER BY Mbps DESC LIMIT 50")
    for side,label in (("src","origem"),("dst","destino")):
        name="COALESCE(MAX(NULLIF("+side+"_asn_name,'')),'Não identificado')"
        country="COALESCE(MAX(NULLIF("+side+"_country,'')),'Não informado')"
        add("Ranking de IPs de "+label,"SELECT "+side+"_ip AS IP,"+side+"_asn AS ASN,"+name+" AS Nome,"+country+" AS Pais,SUM(total_bytes)*8/"+span+"/1e6 AS Mbps,SUM(flow_records) AS Registros,COUNT(DISTINCT "+("dst" if side=="src" else "src")+"_ip) AS Pares"+where+" GROUP BY 1,2 ORDER BY Mbps DESC LIMIT 100")
    # Join only after aggregating interface pairs; catalog is derived and repaired by F2.
    add("Interfaces — entrada e saída","SELECT t.input_if AS Entrada,COALESCE(NULLIF(i.if_name,''),'Não identificado') AS Nome_entrada,t.output_if AS Saida,COALESCE(NULLIF(o.if_name,''),'Não identificado') AS Nome_saida,t.Mbps,t.Registros FROM (SELECT input_if,output_if,SUM(total_bytes)*8/"+span+"/1e6 AS Mbps,SUM(flow_records) AS Registros"+where+" GROUP BY input_if,output_if ORDER BY Mbps DESC LIMIT 50) t LEFT JOIN orby_interface_names i ON i.source='huawei' AND i.if_index=t.input_if LEFT JOIN orby_interface_names o ON o.source='huawei' AND o.if_index=t.output_if ORDER BY t.Mbps DESC")
    # DATETIME stored in UTC. Avoid session-local UNIX_TIMESTAMP and timeGroupAlias
    # expansion in the MariaDB datasource; each finding already has a 10m bucket.
    event_time="TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',bucket_end) AS `time`"
    event_where="bucket_end >= TIMESTAMPADD(SECOND,$__unixEpochFrom(),'1970-01-01 00:00:00') AND bucket_end <= TIMESTAMPADD(SECOND,$__unixEpochTo(),'1970-01-01 00:00:00')"
    def label(column, mapping):
        # ASCII columns; explicit common UTF8 collation on every result branch.
        def lit(value):
            return "_utf8mb4'"+value.replace("'","''")+"' COLLATE utf8mb4_unicode_ci"
        return ("CASE "+column+" "+" ".join("WHEN _ascii'"+k+"' THEN "+lit(v) for k,v in mapping.items())
                +" ELSE CONVERT("+column+" USING utf8mb4) COLLATE utf8mb4_unicode_ci END")
    direction_label=label("direction",{"in":"Recebido","out":"Originado"})
    for protocol,event_table,graph_title,table_title in (
        ("TCP","orby_scan_findings","Achados TCP globais por janela — não filtrados","Achados TCP globais recentes — não filtrados"),
        ("UDP","orby_udp_findings","Possíveis scans UDP globais — não filtrados","Candidatos UDP recentes — não filtrados")):
        labels={"horizontal":"Possível scan horizontal "+protocol,"vertical":"Possível scan vertical "+protocol}
        if protocol=="TCP":
            labels.update(smtp25="SMTP TCP/25 observado",firewall="Auditoria de firewall")
        kind_label=label("kind",labels)
        metric="CONCAT("+direction_label+",_utf8mb4' / ' COLLATE utf8mb4_unicode_ci,"+kind_label+")"
        # Filtros de achados sao explicitamente selecionados sobre a evidencia
        # guardada, nao sobre o rollup: nunca presumir que um IP publico e um
        # unico assinante CGNAT. A evidencia detalhada guarda ate 50 pares.
        filter_by = (" AND direction=${sentido:sqlstring}"
                     " AND (${src_ip:sqlstring}='' OR src_ip=${src_ip:sqlstring})"
                     " AND (${dst_ip:sqlstring}='' OR "
                     " (kind='vertical' AND target_key=${dst_ip:sqlstring}) OR "
                     " JSON_SEARCH(detail,'one',${dst_ip:sqlstring},NULL,'$.evidence[*].dst_ip') IS NOT NULL)"
                     " AND (${porta:sqlstring}='all' OR "
                     " (kind IN ('horizontal','smtp25','firewall') AND target_key=${porta:sqlstring}) OR "
                     " JSON_CONTAINS(detail,JSON_OBJECT('dst_port',CAST(${porta:sqlstring} AS UNSIGNED)),'$.evidence'))"
                     " AND (${iface:sqlstring}='' OR "
                     " JSON_CONTAINS(detail,JSON_OBJECT('input_if',CAST(${iface:sqlstring} AS UNSIGNED)),'$.evidence') OR "
                     " JSON_CONTAINS(detail,JSON_OBJECT('output_if',CAST(${iface:sqlstring} AS UNSIGNED)),'$.evidence'))"
                     " AND (${proto:sqlstring}='all' OR ${proto:sqlstring}='"+protocol.lower()+"')")
        event_filter = event_where + filter_by
        add(graph_title.replace(" — não filtrados"," — filtros aplicados"),
            "SELECT "+event_time+","+metric+" AS metric,COUNT(*) AS value FROM "+event_table+
            " WHERE "+event_filter+" GROUP BY bucket_end,metric ORDER BY time,metric",True,"short",MY)
        add(table_title.replace(" — não filtrados"," — filtros aplicados"),
            "SELECT CAST(bucket_end AS CHAR) AS `Fim (UTC)`,"+direction_label+" AS Sentido,"+
            kind_label+" AS Tipo,src_ip AS Origem,target_key AS Alvo,destinations AS Destinos,ports AS Portas,"+
            "records AS Registros FROM "+event_table+" WHERE "+event_filter+
            " ORDER BY bucket_end DESC LIMIT 100",source=MY)
    # Estado explícito: sem janela x janela sem sinais x janela com sinais.
    # Erro no SQL continua erro visível no Grafana, nunca é convertido em vazio.
    epoch_from="TIMESTAMPADD(SECOND,$__unixEpochFrom(),'1970-01-01 00:00:00')"
    epoch_to="TIMESTAMPADD(SECOND,$__unixEpochTo(),'1970-01-01 00:00:00')"
    def state_sql(proto_name,table,observed):
        return (
            "SELECT '"+proto_name+"' AS Detector,"
            "CASE WHEN COUNT(*)=0 THEN 'Sem janela processada' "
            "WHEN COALESCE(SUM(signals),0)=0 THEN 'Janelas processadas — sem sinais' "
            "ELSE 'Janelas processadas — com sinais' END AS Estado,"
            "COUNT(*) AS Janelas,"
            "COALESCE(SUM("+observed+"),0) AS Pares_observados_F2,"
            "COALESCE(SUM(signals),0) AS Sinais "
            "FROM "+table+" WHERE bucket_end >= "+epoch_from+" AND bucket_end <= "+epoch_to
        )
    add("Estado dos detectores TCP/UDP — global, sem filtros",
        state_sql("TCP","orby_scan_windows","observed")+" UNION ALL "+
        state_sql("UDP","orby_udp_windows","observed_in+observed_out"),source=MY)
    d["panels"][-1]["description"] = (
        "Sem sinais não significa ausência de tráfego ou ataque. "
        "Sem janela processada indica falta de cobertura no período. "
        "Esta síntese é global; filtros de IP/porta não são aplicados."
    )
    for panel in d["panels"]:
        if panel["title"] in ("Achados TCP globais recentes — filtros aplicados",
                              "Candidatos UDP recentes — filtros aplicados"):
            panel["description"] = (
                "Sem linhas = nenhum candidato correspondente aos filtros e à janela, "
                "desde que haja cobertura em 'Estado dos detectores'. "
                "Isso não comprova ausência de ataques. Erros SQL são distintos."
            )
    # Mostra saude do detector mesmo quando nao houve achados. 'Sem dados'
    # significa que nenhuma janela foi gravada, nao ausencia de ataques.
    for proto,table,observed in (("TCP","orby_scan_windows","observed"),
                                  ("UDP","orby_udp_windows","observed_in+observed_out")):
        add("Cobertura do detector "+proto+" — janelas processadas (sem amostragem extrapolada)",
            "SELECT CAST(bucket_end AS CHAR) AS `Janela UTC`,"+observed+
            " AS Pares_Observados,signals AS Sinais,CAST(checked_at AS CHAR) AS Processado_UTC FROM "+
            table+" WHERE "+event_where+" ORDER BY bucket_end DESC LIMIT 50",source=MY)
    return d

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--config",required=True);p.add_argument("--output",required=True);p.add_argument("--clickhouse",action="store_true")
    p.add_argument("--admin-url",default="",help="URL HTTPS explicita para atalhos de investigacao")
    a=p.parse_args();cfg=read_config(a.config)
    Path(a.output).write_text(json.dumps(build(a.clickhouse,cfg,load_profile(cfg),a.admin_url),ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__": main()
