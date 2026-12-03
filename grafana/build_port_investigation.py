"""Dashboard de portas Huawei, com prefixos e bordas do cadastro atual."""
import argparse,copy,json
from pathlib import Path
from build_asn_groups import MY,CH,target
from build_transit_networks import groups_for,contains,variable
from fmn_filters.bidir_config import read_config,load_profile
ROOT=Path(__file__).resolve().parents[1]

def build(ch,cfg,profile):
    ds=CH if ch else MY
    groups=groups_for(cfg,profile)
    d=json.loads((ROOT/"grafana"/"dashboards"/"orbyflow-huawei-live.json").read_text())
    series=next(p for p in d["panels"] if p["type"]=="timeseries")
    table=next(p for p in d["panels"] if p["title"]=="Top portas TCP/UDP")
    d.update(uid="orbyflow-portas-scans",title="Portas, scans e investigação",description="Tráfego observado nas bordas Huawei. Cadastro atual de prefixos; não são ataques confirmados.",version=1,refresh="1m",time={"from":"now-1h","to":"now"},panels=[])
    d["templating"]={"list":[variable("sentido","Sentido",[("Saída","out"),("Entrada","in")]),variable("rede","Rede",[("Todas monitoradas","all")]+[(n,str(i)) for i,(n,_) in enumerate(groups)]),variable("proto","Protocolo",[("TCP + UDP","all"),("TCP","tcp"),("UDP","udp")]),{"type":"textbox","name":"porta","label":"Porta destino (all ou número)","query":"all","current":{"text":"all","value":"all"},"hide":0,"skipUrlSync":False}]}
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
    cutoff="toStartOfMinute(now('UTC') - INTERVAL 3 MINUTE)" if ch else "DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL 3 MINUTE,'%Y-%m-%d %H:%i:00')"
    where+=" AND bucket_utc < "+cutoff
    bucket="toStartOfMinute(bucket_utc) AS time" if ch else "$__timeGroupAlias(bucket_utc,'1m')"
    span="greatest(1,dateDiff('second',$__fromTime,least($__toTime,"+cutoff+")))" if ch else "GREATEST(1,LEAST($__unixEpochTo(),UNIX_TIMESTAMP("+cutoff+"))-$__unixEpochFrom())"
    def add(title,sql,graph=False,unit=None,source=ds):
        p=copy.deepcopy(series if graph else table)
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
    add("Achados TCP globais por janela — não filtrados","SELECT "+event_time+",CONCAT(CASE direction WHEN 'in' THEN 'Recebido' ELSE 'Originado' END,' / ',CASE kind WHEN 'horizontal' THEN 'Possível scan horizontal' WHEN 'vertical' THEN 'Possível scan vertical' WHEN 'smtp25' THEN 'SMTP TCP/25' WHEN 'firewall' THEN 'Auditoria de firewall' ELSE kind END) AS metric,COUNT(*) AS value FROM orby_scan_findings WHERE "+event_where+" GROUP BY bucket_end,metric ORDER BY time,metric",True,"short",MY)
    add("Achados TCP globais recentes — não filtrados","SELECT CAST(bucket_end AS CHAR) AS `Fim (UTC)`,CASE direction WHEN 'in' THEN 'Recebido' ELSE 'Originado' END AS Sentido,CASE kind WHEN 'horizontal' THEN 'Possível scan horizontal' WHEN 'vertical' THEN 'Possível scan vertical' WHEN 'smtp25' THEN 'SMTP TCP/25 observado' WHEN 'firewall' THEN 'Auditoria de firewall' ELSE kind END AS Tipo,src_ip AS Origem,target_key AS Alvo,destinations AS Destinos,ports AS Portas,records AS Registros FROM orby_scan_findings WHERE "+event_where+" ORDER BY bucket_end DESC LIMIT 100",source=MY)
    add("Possíveis scans UDP globais — não filtrados","SELECT "+event_time+",CONCAT(CASE direction WHEN 'in' THEN 'Recebido' ELSE 'Originado' END,' / ',kind) AS metric,COUNT(*) AS value FROM orby_udp_findings WHERE "+event_where+" GROUP BY bucket_end,metric ORDER BY time,metric",True,"short",MY)
    add("Candidatos UDP recentes — não filtrados","SELECT CAST(bucket_end AS CHAR) AS `Fim (UTC)`,CASE direction WHEN 'in' THEN 'Recebido' ELSE 'Originado' END AS Sentido,CASE kind WHEN 'horizontal' THEN 'Possível scan horizontal UDP' WHEN 'vertical' THEN 'Possível scan vertical UDP' ELSE kind END AS Tipo,src_ip AS Origem,target_key AS Alvo,destinations AS Destinos,ports AS Portas,records AS Registros FROM orby_udp_findings WHERE "+event_where+" ORDER BY bucket_end DESC LIMIT 100",source=MY)
    return d

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--config",required=True);p.add_argument("--output",required=True);p.add_argument("--clickhouse",action="store_true")
    a=p.parse_args();cfg=read_config(a.config)
    Path(a.output).write_text(json.dumps(build(a.clickhouse,cfg,load_profile(cfg)),ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__": main()
