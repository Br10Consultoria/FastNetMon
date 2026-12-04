"""Bounded, passive correlation by exact IP. Each source retains its own semantics."""
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address,ip_network
from time import monotonic
import logging
LOG=logging.getLogger(__name__)
from . import scan_watch as sw,port_investigation as pi

CAP=100

def collect(q,cfg,profile,ip,hours,now=None):
    addr=ip_address(ip)
    ip=str(addr)
    if hours not in (1,6,24): raise ValueError("Período: 1, 6 ou 24 horas")
    end=(now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None,second=0,microsecond=0)
    start=end-timedelta(hours=hours)
    nets=sw.networks(cfg,profile)
    owner=[(str(n),label) for n,label in nets if n.version==addr.version and addr in n]
    sections={}
    deadline=monotonic()+10
    def unavailable(name,cols,exc):
        code=exc.args[0] if exc.args and type(exc.args[0]) is int else None
        reason=('Limite de tempo' if isinstance(exc,TimeoutError) or code in (1969,3024) else 'Erro de consulta')
        if code is not None: reason+=' (SQL %d)'%code
        LOG.warning('Evidencias IP: secao=%s tipo=%s codigo=%s',name,type(exc).__name__,code)
        return dict(cols=cols,rows=[],limited=False,error=True,reason=reason)
    def section(name,cols,sql,args,cap=CAP):
        try:
            remaining=min(4,deadline-monotonic())
            if remaining<0.5: raise TimeoutError("Limite total de consulta")
            rows=q("SET STATEMENT max_statement_time=%.2f FOR "%remaining+sql,args)
            sections[name]=dict(cols=cols,rows=rows[:cap],limited=len(rows)>cap,error=False)
        except Exception as exc:
            sections[name]=unavailable(name,cols,exc)
    for proto,table in (("TCP","orby_scan_findings"),("UDP","orby_udp_findings")):
        section("Varreduras "+proto+" — IP como origem ou alvo vertical",
                ("Fim UTC","Sentido","Tipo","Origem","Alvo","Destinos","Portas","Registros"),
                "SELECT bucket_end,direction,kind,src_ip,target_key,destinations,ports,records FROM "+table+" WHERE bucket_end>%s AND bucket_end<=%s AND (src_ip=%s OR (kind='vertical' AND target_key=%s)) ORDER BY bucket_end DESC LIMIT 101",(start,end,ip,ip))
    section("DDoS / regras bidirecionais — IP local ou assinante",
            ("UTC","Regra","Severidade","Sentido","IP local","Assinante","Protocolo","Porta local","Porta remota","PPS","Mbps"),
            "SELECT event_time,rule_name,severity,direction,local_ip,subscriber_ip,protocol,local_port,remote_port,ROUND(pps,1),ROUND(mbps,3) FROM orby_attack_events WHERE event_time>=%s AND event_time<%s AND (local_ip=%s OR subscriber_ip=%s) ORDER BY event_time DESC LIMIT 101",(start,end,ip,ip))
    section("DDoS BGP — IP como destino",
            ("Fim UTC","ASN","Cliente","Destino","Protocolo","Entrada","PPS","Mbps","Origens observadas"),
            "SELECT bucket_end,asn,customer,dst_ip,protocol,input_if,ROUND(pps,1),ROUND(mbps,3),remote_ips FROM orby_bgp_watch WHERE bucket_end>%s AND bucket_end<=%s AND dst_ip=%s ORDER BY bucket_end DESC LIMIT 101",(start,end,ip))
    section("Alertas passivos — IP de origem ou destino registrado",
            ("UTC","Regra","Severidade","Tipo","Origem","Destino","Protocolo","Porta","PPS","Mbps"),
            "SELECT event_time,rule_name,severity,attack_kind,src_ip,dst_ip,protocol,dst_port,ROUND(pps,1),ROUND(mbps,3) FROM orby_alerts WHERE event_time>=%s AND event_time<%s AND (src_ip=%s OR dst_ip=%s) ORDER BY event_time DESC LIMIT 101",(start,end,ip,ip))
    section("Reputação / C2 — comunicação registrada (saída)",
            ("IP cliente","IP público","IP listado","Protocolo","Porta remota","Categoria","Fontes","Malware informado","Primeiro UTC","Último UTC"),
            "SELECT cpe_ip,public_ip,remote_ip,protocol,remote_port,category,sources,malware,first_seen,last_seen FROM orby_threat_hits WHERE last_seen>=%s AND first_seen<%s AND (cpe_ip=%s OR public_ip=%s OR remote_ip=%s) ORDER BY last_seen DESC LIMIT 101",(start,end,ip,ip,ip))
    section("Reputação / C2 — comunicação registrada (entrada)",
            ("Alvo","IP listado","Protocolo","Porta remota","Categoria","Fontes","Malware informado","Primeiro UTC","Último UTC"),
            "SELECT target_ip,remote_ip,protocol,remote_port,category,sources,malware,first_seen,last_seen FROM orby_threat_inbound WHERE last_seen>=%s AND first_seen<%s AND (target_ip=%s OR remote_ip=%s) ORDER BY last_seen DESC LIMIT 101",(start,end,ip,ip))
    # Current listings, not historical evidence. Limit before matching: if too many,
    # report incomplete rather than silently treating missing matches as clean.
    name="Blacklists ativas — estado atual"
    try:
        remaining=min(4,deadline-monotonic())
        if remaining<0.5: raise TimeoutError("Limite total de consulta")
        raw=q("SET STATEMENT max_statement_time=%.2f FOR "%remaining+"SELECT entry,source_label,category,first_seen,last_seen FROM orby_reputation_listings WHERE removed_at IS NULL LIMIT 10001",())
        if len(raw)>10000: raise ValueError("Limite de listagens")
        matches=[]
        for row in raw:
            try: n=ip_network(row[0],strict=False)
            except ValueError: continue
            if n.version==addr.version and addr in n: matches.append(row)
        sections[name]=dict(cols=("IP/bloco","Fonte","Categoria","Primeiro UTC","Último UTC"),rows=matches[:CAP],limited=len(matches)>CAP,error=False)
    except Exception as exc:
        sections[name]=unavailable(name,(),exc)
    section("Saúde das fontes de reputação — estado atual",("Fonte","Último sucesso UTC","Estado"),
            "SELECT source,last_ok,status FROM orby_reputation_sources ORDER BY source LIMIT 101",())
    section("Saúde das fontes C2 — estado atual",("Fonte","Último sucesso UTC","Estado"),
            "SELECT label,last_ok,status FROM orby_threat_sources ORDER BY label LIMIT 101",())
    # Independent budget for flow evidence. Exact IP/time indexes, disjoint
    # branches avoid double counting when the two endpoints are identical.
    deadline=monotonic()+12
    stop=end-timedelta(minutes=3)
    for direction in ("in","out"):
        title="Tráfego observado — "+("entrada" if direction=="in" else "saída")
        cols=("Protocolo","Porta destino","Registros","Bytes estimados","Pacotes estimados","Primeiro UTC","Último UTC")
        try:
            args=[start,stop]
            local="dst" if direction=="in" else "src"
            face=pi.face(cfg,direction,args)
            scope=pi.cidrs(local+"_ip",[n for n,_ in nets],args)
            predicate="source='huawei' AND bucket_utc>=%s AND bucket_utc<%s AND "+face+" AND "+scope
            branches=[];params=[]
            for side in ("src","dst"):
                index="ix_pairs_"+side+"_time"
                condition=side+"_ip=%s"+(" AND src_ip<>%s" if side=="dst" else "")
                branches.append("SELECT protocol,dst_port,SUM(flow_records) AS records,SUM(total_bytes) AS bytes_est,SUM(total_packets) AS packets_est,MIN(bucket_utc) AS first_seen,MAX(bucket_utc) AS last_seen FROM orby_ip_pairs_minute FORCE INDEX ("+index+") WHERE "+predicate+" AND "+condition+" GROUP BY protocol,dst_port")
                params.extend(args+[ip]+([ip] if side=="dst" else []))
            section(title,cols,"SELECT protocol,dst_port,SUM(records),ROUND(SUM(bytes_est),0),ROUND(SUM(packets_est),0),MIN(first_seen),MAX(last_seen) FROM ("+" UNION ALL ".join(branches)+") AS p GROUP BY protocol,dst_port ORDER BY SUM(bytes_est) DESC LIMIT 101",tuple(params))
        except Exception as exc:
            sections[title]=unavailable(title,cols,exc)
    for side in ("src","dst"):
        section("Identificação observada — "+("origem" if side=="src" else "destino"),
                ("ASN","Nome","País","Prefixo exportado","Último UTC"),
                "SELECT "+side+"_asn,"+side+"_asn_name,"+side+"_country,"+side+"_prefix,MAX(bucket_utc) FROM orby_ip_pairs_minute FORCE INDEX (ix_pairs_"+side+"_time) WHERE source='huawei' AND "+side+"_ip=%s AND bucket_utc>=%s AND bucket_utc<%s GROUP BY 1,2,3,4 ORDER BY MAX(bucket_utc) DESC LIMIT 101",(ip,start,stop))
    # Experimental behavior is context only, not an automatic escalation.
    section("Comportamento horário — IP de origem persistente ou destino concentrado",
            ("Fim UTC","Protocolo","Sentido","Padrão","Rede","IP","Porta","Pares distintos","Intervalos","Registros"),
            "SELECT bucket_end,protocol,direction,kind,network,ip,port,peers,slices,records FROM orby_behavior_findings WHERE ip=%s AND bucket_end>%s AND bucket_end<=%s ORDER BY bucket_end DESC LIMIT 101",(ip,start,end))
    section("Comportamento 6/24h — janelas terminadas no período (podem começar antes)",
            ("Fim UTC","Horas","Protocolo","Sentido","Padrão","Rede","IP","Porta","Pares distintos","Intervalos","Registros"),
            "SELECT bucket_end,horizon,protocol,direction,kind,network,ip,port,peers,slices,records FROM orby_behavior_long_findings WHERE ip=%s AND bucket_end>%s AND bucket_end<=%s ORDER BY bucket_end DESC LIMIT 101",(ip,start,end))
    # Prioritization, not an automated abuse verdict. SMTP audit is not a scan.
    scan_windows=set()
    for name in ("Varreduras TCP — IP como origem ou alvo vertical","Varreduras UDP — IP como origem ou alvo vertical"):
        for r in sections[name]["rows"]:
            if r[2] in ("horizontal","vertical") and r[3]==ip:
                scan_windows.add(r[0])
    reasons=[]
    if len(scan_windows)>=2: reasons.append("Padrão de scan como origem em múltiplas janelas observadas.")
    elif scan_windows: reasons.append("Padrão de scan como origem em uma janela observada.")
    if sections["Blacklists ativas — estado atual"]["rows"]: reasons.append("Correspondência atual em lista local; pode ser um prefixo abrangente.")
    for name in ("DDoS / regras bidirecionais — IP local ou assinante","DDoS BGP — IP como destino","Alertas passivos — IP de origem ou destino registrado","Reputação / C2 — comunicação registrada (saída)","Reputação / C2 — comunicação registrada (entrada)"):
        if sections[name]["rows"]: reasons.append(name+": verificar papel e evidências.")
    priority="Revisão prioritária" if len(scan_windows)>=2 else "Revisar evidências" if reasons else "Sem indicador adicional nas consultas disponíveis"
    return dict(ip=ip,start=start,end=end,traffic_end=stop,owner=owner,sections=sections,priority=priority,reasons=reasons,incomplete=any(s["error"] or s["limited"] for s in sections.values()))

def render_report(result,ptr=None):
    def clean(v):
        return str(v if v is not None else "—").replace("\r"," ").replace("\n"," ").replace("\t"," ")
    lines=["ORBYFLOW — RELATÓRIO TÉCNICO PARA REVISÃO",
           "IP: "+result["ip"],"Período UTC: %s a %s"%(result["start"],result["end"]),
           "Fluxos até UTC: "+str(result["traffic_end"]),
           "Cadastro atual: "+("; ".join(n+" — "+label for n,label in result["owner"]) or "Fora dos prefixos cadastrados"),
           "Prioridade de investigação: "+result["priority"],
           "Não é confirmação de ataque ou autoria. Revise e remova dados de terceiros antes de encaminhar.",
           "Registros são amostrados; bytes/pacotes estimados; ausência de dados não comprova segurança.",
           "Não some eventos de fontes distintas; as fontes podem se sobrepor.",
           "C2: agregados primeiro/último registro sobrepostos ao período. Reputação: estado atual, não histórico."]
    if result["incomplete"]: lines.append("ATENÇÃO: uma ou mais seções indisponíveis ou limitadas.")
    lines.extend(result["reasons"])
    if ptr: lines.append("PTR: "+clean(ptr["status"])+" — "+", ".join(clean(n) for n in ptr["names"]))
    for title,s in result["sections"].items():
        lines.extend(["",title])
        if s["error"]: lines.append("Fonte indisponível: "+s.get("reason","motivo não informado")+".");continue
        if s["limited"]: lines.append("Exibindo até 100 resultados.")
        lines.append(" | ".join(s["cols"]))
        lines.extend(" | ".join(clean(v) for v in row) for row in s["rows"])
        if not s["rows"]: lines.append("Nenhuma correspondência na fonte consultada.")
    return "\n".join(lines)+"\n"
