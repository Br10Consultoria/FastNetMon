"""Read-only report for a selected registered BGP transit customer.
No raw flows, no cross-customer evidence payloads, no automatic notifications.
"""
import csv,io
from datetime import datetime,timedelta,timezone
from ipaddress import ip_network
from time import monotonic
from .transit_customers import validate_customers,own_prefixes

CAP=100
def customers(cfg,profile):
    return validate_customers(cfg.get("transit_customers",[]),own_prefixes(cfg,profile))

def prefix_pred(col,cidrs):
    if col not in ("dst_ip","src_ip","ip","target_key"): raise ValueError("Coluna inválida")
    clauses=[];args=[]
    for c in cidrs:
        n=ip_network(c)
        clauses.append("(LENGTH(INET6_ATON("+col+"))=%s AND INET6_ATON("+col+") BETWEEN UNHEX(%s) AND UNHEX(%s))")
        args.extend((len(n.network_address.packed),n.network_address.packed.hex(),n.broadcast_address.packed.hex()))
    if not clauses: raise ValueError("Sem prefixos")
    return "("+" OR ".join(clauses)+")",tuple(args)

def collect(q,cfg,profile,index,hours,now=None):
    cs=customers(cfg,profile)
    if type(index) is not int or not 0<=index<len(cs): raise ValueError("Cliente BGP inválido")
    if hours not in (24,168): raise ValueError("Período: 24 horas ou 7 dias")
    customer=cs[index];label="%s / AS%d"%(customer["name"],customer["asn"])
    end=(now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None,second=0,microsecond=0)
    start=end-timedelta(hours=hours)
    sections=[];deadline=monotonic()+18
    def fetch(sql,args):
        remaining=min(4,deadline-monotonic())
        if remaining<0.5: raise TimeoutError("Limite total")
        return q("SET STATEMENT max_statement_time=%.2f FOR "%remaining+sql,args)
    def section(title,table,where,args,columns,select):
        item=dict(title=title,columns=columns,total=None,rows=[],limited=False,error=False)
        try:
            count=fetch("SELECT COUNT(*) FROM "+table+" WHERE "+where,args)
            item["total"]=int(count[0][0])
            rows=fetch("SELECT "+select+" FROM "+table+" WHERE "+where+" ORDER BY bucket_end DESC LIMIT %d"%(CAP+1),args)
            item["rows"]=rows[:CAP];item["limited"]=len(rows)>CAP
        except Exception as exc:
            code=exc.args[0] if exc.args and type(exc.args[0]) is int else None
            item["error"]=True;item["reason"]="Consulta indisponível"+(" (SQL %d)"%code if code is not None else "")
        sections.append(item)
    # Match the historical recorded ownership label exactly; mixed network scan groups
    # are excluded rather than exposing other customers or assigning global counts.
    scope="JSON_LENGTH(JSON_EXTRACT(detail,'$.networks'))=1 AND BINARY JSON_UNQUOTE(JSON_EXTRACT(detail,'$.networks[0]'))=BINARY %s"
    period="bucket_end>%s AND bucket_end<=%s"
    src_pred,src_args=prefix_pred("src_ip",customer["cidrs"])
    dst_pred,dst_args=prefix_pred("target_key",customer["cidrs"])
    scan_scope=scope+" AND ((direction='out' AND "+src_pred+") OR (direction='in' AND (kind<>'vertical' OR "+dst_pred+")))"
    for proto,table in (("TCP","orby_scan_findings"),("UDP","orby_udp_findings")):
        section("Achados "+proto+" — janelas de 10 min",table,period+" AND "+scan_scope,(start,end,label)+src_args+dst_args,
                ("Fim UTC","Sentido","Tipo","Origem","Alvo","Destinos","Portas","Registros"),"bucket_end,direction,kind,src_ip,target_key,destinations,ports,records")
    for hours_col,table in ((False,"orby_behavior_findings"),(True,"orby_behavior_long_findings")):
        pred,params=prefix_pred("ip",customer["cidrs"])
        # The stored label is authoritative for the observed local side. For an
        # outbound persistent origin or inbound concentrated destination, also
        # verify current ownership; the other two roles are remote by definition.
        local_scope="BINARY network=BINARY %s AND (((direction='out' AND kind='persistent') OR (direction='in' AND kind='distributed')) AND "+pred+" OR ((direction='in' AND kind='persistent') OR (direction='out' AND kind='distributed')))"
        col=("Fim UTC",)+(("Horas",) if hours_col else ())+("Protocolo","Sentido","Tipo","IP","Porta","Pares distintos","Intervalos","Registros")
        select="bucket_end,"+("horizon," if hours_col else "")+"protocol,direction,kind,ip,port,peers,slices,records"
        section("Comportamento "+("6/24h" if hours_col else "1h"),table,period+" AND "+local_scope,(start,end,label)+params,col,select)
    pred,params=prefix_pred("dst_ip",customer["cidrs"])
    section("Sinais DDoS BGP — destino", "orby_bgp_watch",period+" AND asn=%s AND BINARY customer=BINARY %s AND "+pred,(start,end,customer["asn"],customer["name"])+params,
            ("Fim UTC","IP destino","Protocolo","Interface","PPS","Mbps","Origens observadas","Registros"),"bucket_end,dst_ip,protocol,input_if,ROUND(pps,1),ROUND(mbps,3),remote_ips,records")
    coverage=[]
    for name,table,step,extra in (("TCP","orby_scan_windows",10,""),("UDP","orby_udp_windows",10,""),("Comportamento 1h","orby_behavior_windows",60,""),("Comportamento 6h","orby_behavior_long_windows",60," AND horizon=6 AND state='complete'"),("Comportamento 24h","orby_behavior_long_windows",60," AND horizon=24 AND state='complete'")):
        # Only whole closed slots after the left edge, with respective lag.
        lag={"TCP":3,"UDP":6,"Comportamento 1h":8,"Comportamento 6h":14,"Comportamento 24h":14}[name]
        cutoff=end-timedelta(minutes=lag)
        cutoff=cutoff.replace(minute=cutoff.minute//step*step) if step==10 else cutoff.replace(minute=0)
        first=start.replace(minute=start.minute//step*step) if step==10 else start.replace(minute=0)
        expected=max(0,int((cutoff-first).total_seconds()//(step*60)))
        try:
            n=fetch("SELECT COUNT(*) FROM "+table+" WHERE bucket_end>%s AND bucket_end<=%s"+extra,(first,cutoff))
            coverage.append((name,int(n[0][0]),expected))
        except Exception: coverage.append((name,None,expected))
    return dict(customer=customer,label=label,start=start,end=end,sections=sections,coverage=coverage,
                incomplete=any(s["error"] for s in sections) or any(n is None or n!=expected for _,n,expected in coverage))

NOTES=("Relatório de triagem passiva; não confirma ataques nem autoria.",
       "Cadastro atual e rótulo de rede registrado. Grupos TCP/UDP com múltiplas redes são omitidos; alterações históricas do cadastro podem reduzir cobertura.",
       "Não some achados entre detectores ou períodos sobrepostos. Registros amostrados não são conexões. Janelas comportamentais podem começar antes do período.",
       "Sem consulta externa, sem alteração de ACL ou mitigação. Revise IPs de terceiros antes de compartilhar.")
def clean(v):
    return str(v if v is not None else "—").replace("\r"," ").replace("\n"," ").replace("\t"," ")

def render_text(r):
    lines=["ORBYFLOW — RELATÓRIO DE SEGURANÇA BGP",r["label"],"Prefixos: "+", ".join(r["customer"]["cidrs"]),"Período UTC: %s a %s"%(r["start"],r["end"]),*NOTES]
    if r["incomplete"]: lines.append("ATENÇÃO: cobertura incompleta ou consultas indisponíveis.")
    lines.append("Cobertura de execução (não completude de pacotes):")
    lines.extend("%s: %s/%s"%(name,"indisponível" if n is None else n,expected) for name,n,expected in r["coverage"])
    for s in r["sections"]:
        lines.extend(["",s["title"],"Total de achados no escopo: "+clean(s["total"])])
        if s["error"]: lines.append(s["reason"])
        if s["limited"]: lines.append("Detalhes limitados aos 100 mais recentes.")
        lines.append(" | ".join(s["columns"]))
        lines.extend(" | ".join(map(clean,row)) for row in s["rows"])
    return "\n".join(lines)+"\n"

def render_csv(r):
    out=io.StringIO();w=csv.writer(out,delimiter=";")
    def safe(v):
        v=clean(v)
        return "'"+v if v.lstrip()[:1] in ("=","+","-","@") else v
    def row(values): w.writerow([safe(v) for v in values])
    row(["Cliente",r["label"]]);row(["UTC início",r["start"],"UTC fim",r["end"]])
    row(["Cobertura incompleta",r.get("incomplete",False)])
    row(["Prefixos",", ".join(r.get("customer",{}).get("cidrs",[]))])
    for note in NOTES: row([note])
    for name,n,e in r["coverage"]: row(["Cobertura",name,n,e])
    for s in r["sections"]:
        row([s["title"],"Total",s["total"],"Limitado",s["limited"],"Erro",s.get("reason","")])
        row(s["columns"])
        for values in s["rows"]: row(values)
    return "\ufeff"+out.getvalue()
