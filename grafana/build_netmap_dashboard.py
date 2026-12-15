"""Generate a MySQL dashboard for either MariaDB or ClickHouse flow installs.
Private IP panels are explicitly opt-in; the dashboard never queries raw NAT.
"""
import argparse,json
from pathlib import Path

DS={"type":"mysql","uid":"orbyflow-mysql"}
TIME="bucket_end BETWEEN TIMESTAMPADD(SECOND,$__unixEpochFrom(),'1970-01-01 00:00:00') AND TIMESTAMPADD(SECOND,$__unixEpochTo(),'1970-01-01 00:00:00')"
BASE=TIME+" AND (${iface:sqlstring}='' OR CAST(if_index AS CHAR)=${iface:sqlstring})"
PRIVATE=BASE+" AND (${ip:sqlstring}='' OR private_ip=${ip:sqlstring}) AND (${proto:sqlstring}='all' OR protocol=${proto:sqlstring}) AND (${classe:sqlstring}='all' OR classification=${classe:sqlstring})"
RANK="orbymon_private.orby_netmap_grafana_rank"
DEST="orbymon_private.orby_netmap_grafana_destinations"
GROUP="orbymon_private.orby_netmap_grafana_groups"
WINDOW="orby_netmap_window_metrics"

def textbox(name,label):
    return dict(type="textbox",name=name,label=label,query="",current=dict(text="",value=""),hide=0,skipUrlSync=True)

def custom(name,label,items):
    return dict(type="custom",name=name,label=label,query=",".join(t+" : "+v for t,v in items),
                current=dict(text=items[0][0],value=items[0][1]),hide=0,multi=False,includeAll=False,
                options=[dict(text=t,value=v,selected=i==0) for i,(t,v) in enumerate(items)])

def build(private=False):
    d=dict(id=None,uid="orbyflow-cgnat-netmap",title="CGNAT — NETMAP e investigação por IP privado" if private else "CGNAT — Cobertura NETMAP",
           tags=["orbyflow","cgnat","netmap"],schemaVersion=39,version=1,editable=False,timezone="browser",
           time={"from":"now-1h","to":"now"},refresh="1m",panels=[],
           description="Análise passiva dos fluxos Huawei mapeados pelo NETMAP, não um registro NAT integral.")
    variables=[textbox("iface","ifIndex (vazio = todos)")]
    if private:
        variables.extend([textbox("ip","IP privado candidato"),
                          custom("proto","Protocolo",[("Todos","all"),("TCP","tcp"),("UDP","udp")]),
                          custom("classe","Classificação",[("Todas","all"),("Possível ataque","possible_attack"),("Investigar","traffic_review"),("Transferência compatível","bulk_compatible")])])
    d["templating"]={"list":variables}
    y=0
    def panel(title,sql=None,kind="table",height=9,description="",unit=None):
        nonlocal y
        p=dict(id=len(d["panels"])+1,type=kind,title=title,description=description,gridPos=dict(x=0,y=y,w=24,h=height))
        y+=height
        if sql:
            p["datasource"]=DS
            p["targets"]=[dict(refId="A",datasource=DS,editorMode="code",rawQuery=True,rawSql=sql,format="time_series" if kind=="timeseries" else "table")]
            p["fieldConfig"]={"defaults":({"unit":unit} if unit else {}),"overrides":[]}
            p["options"]={"showHeader":True,"enablePagination":True,"cellHeight":"sm"} if kind=="table" else {"legend":{"displayMode":"list","placement":"bottom","showLegend":True},"tooltip":{"mode":"multi"}}
        else:
            p["options"]={"mode":"markdown","content":description}
        d["panels"].append(p)
    panel("Como interpretar",kind="text",height=4,description=
          "**NETMAP determinístico • Huawei:** IP privado candidato, não identidade do assinante. "
          "As janelas de cinco minutos são sobrepostas; não somar janelas como tráfego ou incidentes. "
          "As taxas são estimativas de NetStream. O ranking é limitado e não contém todo o tráfego. "
          +("Acesso a IPs privados habilitado para usuários autorizados do Grafana. " if private else "IP privado oculto; detalhes permanecem no painel administrativo. ")
          +"Cobertura independe dos filtros de IP/protocolo/classificação. Ausência de dados não indica normalidade.")
    panel("Último ciclo do detector — estado público e análise privada",
          "SELECT CAST(w.bucket_end AS CHAR) AS 'Fim UTC',w.if_index AS ifIndex,w.state AS 'Estado detector',p.state AS 'Estado NETMAP',p.validity AS Vigência,ROUND(TIMESTAMPDIFF(SECOND,w.bucket_end,UTC_TIMESTAMP())/60,1) AS 'Idade min' FROM orby_cgnat_window_status w JOIN (SELECT if_index,MAX(bucket_end) AS last_end FROM orby_cgnat_window_status WHERE "+BASE+" GROUP BY if_index) x ON x.if_index=w.if_index AND x.last_end=w.bucket_end LEFT JOIN "+WINDOW+" p ON p.if_index=w.if_index AND p.bucket_end=w.bucket_end ORDER BY w.if_index",height=5,description="Estado NETMAP vazio significa que a janela pública não possui análise privada armazenada. Idade relativa ao momento atual.")
    panel("Última janela por interface — cobertura e vigência",
          "SELECT CAST(w.bucket_end AS CHAR) AS 'Fim UTC',w.if_index AS ifIndex,w.state AS Estado,w.eligible_records AS Elegíveis,w.mapped_records AS Mapeados,ROUND(100*w.mapped_records/NULLIF(w.eligible_records,0),2) AS 'Cobertura %',w.signals AS 'Origens/protocolos sinalizados',w.validity AS Vigência,w.rank_limited AS 'Ranking limitado',w.mapping_states AS 'Estados do mapeamento' FROM "+WINDOW+" w JOIN (SELECT if_index,MAX(bucket_end) AS last_end FROM "+WINDOW+" WHERE "+BASE+" GROUP BY if_index) x ON x.if_index=w.if_index AND x.last_end=w.bucket_end ORDER BY w.if_index",height=6)
    panel("Cobertura NETMAP por janela (%)",
          "SELECT TIMESTAMPDIFF(SECOND,'1970-01-01',bucket_end) AS time,CAST(if_index AS CHAR) AS metric,ROUND(100*mapped_records/NULLIF(eligible_records,0),2) AS value FROM "+WINDOW+" WHERE "+BASE+" ORDER BY time,metric","timeseries",8,unit="percent")
    panel("Registros não mapeados por janela",
          "SELECT TIMESTAMPDIFF(SECOND,'1970-01-01',bucket_end) AS time,CAST(if_index AS CHAR) AS metric,eligible_records-mapped_records AS value FROM "+WINDOW+" WHERE "+BASE+" ORDER BY time,metric","timeseries",7)
    panel("Sinais privados por janela (inclui revisão)",
          "SELECT TIMESTAMPDIFF(SECOND,'1970-01-01',bucket_end) AS time,CAST(if_index AS CHAR) AS metric,signals AS value FROM "+WINDOW+" WHERE "+BASE+" ORDER BY time,metric","timeseries",7)
    if private:
        panel("Classificações por janela — origens/protocolos no ranking",
              "SELECT TIMESTAMPDIFF(SECOND,'1970-01-01',bucket_end) AS time,classification AS metric,COUNT(*) AS value FROM "+RANK+" WHERE "+PRIVATE+" GROUP BY bucket_end,classification ORDER BY time,metric","timeseries",8)
        panel("Ranking de IPs privados candidatos",
              "SELECT private_ip AS 'IP privado',protocol AS Protocolo,classification AS Classe,severity AS Prioridade,MAX(peak_mbps) AS 'Pico Mbps',MAX(peak_pps) AS 'Pico PPS',COUNT(*) AS Janelas,CAST(MAX(bucket_end) AS CHAR) AS 'Última janela UTC' FROM "+RANK+" WHERE "+PRIVATE+" GROUP BY private_ip,protocol,classification,severity ORDER BY (severity='high') DESC,MAX(peak_mbps) DESC LIMIT 100",height=12)
        panel("Eventos recentes por IP privado — classificação e histórico",
              "SELECT CAST(bucket_end AS CHAR) AS 'Fim UTC',if_index AS ifIndex,private_ip AS 'IP privado',public_ips AS 'IPs públicos',protocol AS Protocolo,classification AS Classe,severity AS Prioridade,mean_mbps AS 'Média Mbps',peak_mbps AS 'Pico Mbps',peak_pps AS 'Pico PPS',bytes_per_packet AS 'Bytes/pacote',destinations AS Destinos,ports AS Portas,history_windows AS 'Janelas histórico',history_peak_mbps AS 'Mediana pico histórico Mbps',signals AS Sinais FROM "+RANK+" WHERE "+PRIVATE+" ORDER BY bucket_end DESC,(severity='high') DESC,peak_mbps DESC LIMIT 200",height=13)
        panel("Scan e flags TCP por IP privado",
              "SELECT CAST(bucket_end AS CHAR) AS 'Fim UTC',private_ip AS 'IP privado',protocol AS Protocolo,classification AS Classe,horizontal_count AS 'Destinos na mesma porta',horizontal_port AS 'Porta horizontal',vertical_count AS 'Portas no mesmo destino',vertical_dst AS 'Destino vertical',syn_pps AS 'PPS registros SYN',ack_pps AS 'PPS registros ACK',rst_pps AS 'PPS registros RST',signals AS Sinais FROM "+RANK+" WHERE "+PRIVATE+" AND (JSON_CONTAINS(signals,JSON_QUOTE('padrao horizontal')) OR JSON_CONTAINS(signals,JSON_QUOTE('padrao vertical')) OR protocol='tcp') ORDER BY bucket_end DESC,(severity='high') DESC,peak_pps DESC LIMIT 200",height=11,
              description="Flags acumuladas por registro NetStream, não contagem exata de flags por pacote. Inclui TCP sinalizado, mesmo sem scan.")
        panel("Destinos, ASN e contexto de reputação",
              "SELECT CAST(bucket_end AS CHAR) AS 'Fim UTC',private_ip AS 'IP privado',protocol AS Protocolo,classification AS Classe,destination AS Destino,destination_port AS Porta,mean_mbps AS 'Média Mbps',pps AS PPS,asn AS ASN,asn_name AS 'Nome ASN',reputation_context AS 'Contexto reputação' FROM "+DEST+" WHERE "+PRIVATE+" ORDER BY bucket_end DESC,mean_mbps DESC LIMIT 200",height=12,
              description="ASN e reputação dependem das bases locais. Campos vazios não comprovam ausência de risco; os destinos são evidências limitadas.")
        panel("Concentração distribuída por IP privado",
              "SELECT CAST(bucket_end AS CHAR) AS 'Fim UTC',event_minute AS 'Minuto UTC',if_index AS ifIndex,protocol AS Protocolo,destination AS Destino,destination_port AS Porta,private_origins AS 'IPs privados candidatos',origin_count AS Origens,mbps AS Mbps,pps AS PPS,common_targets AS 'Destinos do grupo' FROM "+GROUP+" WHERE "+BASE+" AND (${proto:sqlstring}='all' OR protocol=${proto:sqlstring}) AND (${ip:sqlstring}='' OR JSON_CONTAINS(private_origins,JSON_QUOTE(${ip:sqlstring}))) ORDER BY bucket_end DESC,mbps DESC LIMIT 200",height=12,
              description="Não aplica filtro de classificação: grupos podem conter origens em revisão. Não confirma botnet.")
    return d

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--private-ips",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    a.output.write_text(json.dumps(build(a.private_ips),ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":main()
