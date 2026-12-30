"""Read-only Huawei F2 investigation; no inference of a confirmed attack."""
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from ipaddress import ip_network,ip_address
import csv
from io import StringIO
from .scan_watch import networks
from . import ip_class

FIELDS=("src_ip","dst_ip","protocol","port","input_if","output_if","src_asn","dst_asn","src_name","dst_name","src_country","dst_country","records","bytes","packets","first","last")
CAP=5000
REVERSE_CAP=200

def options(cfg,profile):
    return list(dict.fromkeys(label for _,label in networks(cfg,profile)))

def integer(v,maximum):
    if not v: return None
    if not str(v).isascii() or not str(v).isdigit() or not 1<=int(v)<=maximum:
        raise ValueError("Filtro numérico inválido")
    return int(v)

def parse(form,labels):
    def net(k):
        v=form.get(k,"").strip()
        return ip_network(v,strict=False) if v else None
    src,dst=net("src"),net("dst")
    d,p=form.get("direction"),form.get("protocol")
    if d not in ("in","out") or p not in ("tcp","udp","both"): raise ValueError("Sentido/protocolo inválido")
    group=form.get("group","")
    if group and group not in labels: raise ValueError("Rede inválida")
    start,end=(datetime.strptime(form[k],"%Y-%m-%dT%H:%M") for k in ("start","end"))
    if end>datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(minutes=1): raise ValueError("Fim UTC no futuro")
    exact=any(n and n.num_addresses==1 for n in (src,dst))
    if not timedelta(0)<end-start<=timedelta(hours=24 if exact else 6): raise ValueError("Até 6h ou 24h com IP exato")
    country=form.get("country","").strip().upper()
    if country and (len(country)!=2 or not country.isascii() or not country.isalpha()): raise ValueError("País: código ISO de 2 letras")
    filters = {}
    for side in ("src", "dst"):
        for suffix, choices in (("_class", ip_class.CHOICES), ("_family", ip_class.FAMILIES)):
            key = side + suffix
            filters[key] = form.get(key) or "all"
            if filters[key] not in choices:
                raise ValueError("Tipo ou família de IP inválido")
    return dict(**filters,start=start,end=end,src=src,dst=dst,direction=d,protocol=p,group=group,port=integer(form.get("port"),65535),asn=integer(form.get("asn"),4294967295),country=country,iface=integer(form.get("iface"),4294967295))

def cidrs(col,nets,args):
    parts=[]
    for n in nets:
        if n.num_addresses==1:
            parts.append(col+"=%s"); args.append(str(n.network_address))
        else:
            parts.append("(LENGTH(INET6_ATON("+col+"))=%s AND INET6_ATON("+col+") BETWEEN UNHEX(%s) AND UNHEX(%s))")
            args.extend((len(n.network_address.packed),n.network_address.packed.hex(),n.broadcast_address.packed.hex()))
    if not parts: raise ValueError("Nenhum prefixo monitorado")
    return "("+" OR ".join(parts)+")"

def face(cfg,d,args):
    ids=cfg["observation_ifindexes"].get(d,[])
    if cfg["source"]!="huawei" or not ids or any(type(i) is not int or i<=0 for i in ids): raise ValueError("Configure bordas Huawei")
    args.extend((0 if d=="in" else 1,*ids))
    return "netflow_direction=%s AND "+("input_if" if d=="in" else "output_if")+" IN ("+",".join(["%s"]*len(ids))+")"

PROTO="CASE WHEN protocol IN ('tcp','6') THEN 'tcp' ELSE 'udp' END"
BASE="source='huawei' AND bucket_utc >= %s AND bucket_utc < %s"

def build_query(cfg,nets,o):
    a=[o["start"],o["end"]]
    local,remote=("dst","src") if o["direction"]=="in" else ("src","dst")
    where=[BASE,face(cfg,o["direction"],a),"protocol IN ('tcp','udp','6','17')","dst_port>0",cidrs(local+"_ip",[n for n,l in nets if not o["group"] or l==o["group"]],a)]
    for k in ("src","dst"):
        for suffix in ("_class", "_family"):
            choice = o.get(k + suffix, "all")
            if choice != "all":
                where.append(ip_class.expression(k + "_ip", family=suffix == "_family") + "=%s")
                a.append(choice)
        if o[k]: where.append(cidrs(k+"_ip",[o[k]],a))
    if o["protocol"]!="both":
        where.append("protocol IN (%s,%s)");a.extend((o["protocol"],"6" if o["protocol"]=="tcp" else "17"))
    for key,col in (("port","dst_port"),("asn",remote+"_asn"),("country",remote+"_country")):
        if o[key] not in (None,""): where.append(col+"=%s");a.append(o[key])
    if o["iface"]:
        where.append("(input_if=%s OR output_if=%s)");a.extend((o["iface"],o["iface"]))
    sql=("SET STATEMENT max_statement_time=15 FOR SELECT src_ip,dst_ip,"+PROTO+" AS proto,dst_port,input_if,output_if,src_asn,dst_asn,"
         "MAX(NULLIF(src_asn_name,'')),MAX(NULLIF(dst_asn_name,'')),MAX(NULLIF(src_country,'')),MAX(NULLIF(dst_country,'')),"
         "SUM(flow_records),SUM(total_bytes),SUM(total_packets),MIN(bucket_utc),MAX(bucket_utc) FROM orby_ip_pairs_minute WHERE "+" AND ".join(where)+
         " GROUP BY src_ip,dst_ip,proto,dst_port,input_if,output_if,src_asn,dst_asn LIMIT %s")
    return sql,tuple(a+[CAP+1])

def reverse_query(cfg,o,pairs):
    a=[o["start"],o["end"]]
    predicate=face(cfg,"in" if o["direction"]=="out" else "out",a)
    terms=[]
    for src,dst,proto in pairs:
        terms.append("(src_ip=%s AND dst_ip=%s AND protocol IN (%s,%s))")
        a.extend((dst,src,proto,"6" if proto=="tcp" else "17"))
    return ("SET STATEMENT max_statement_time=10 FOR SELECT dst_ip,src_ip,"+PROTO+" AS proto,SUM(flow_records),SUM(total_bytes) FROM orby_ip_pairs_minute WHERE "+BASE+" AND "+predicate+" AND ("+" OR ".join(terms)+") GROUP BY dst_ip,src_ip,proto",tuple(a))

def report(q,cfg,profile,o):
    from .f2_investigation_guard import guarded
    q=guarded(q,o["start"],o["end"])
    nets=networks(cfg,profile)
    sql,a=build_query(cfg,nets,o)
    raw=q(sql,a)
    if len(raw)>CAP: raise ValueError("Mais de 5000 grupos; refine os filtros. Nenhum total parcial exibido.")
    rows=[dict(zip(FIELDS,r)) for r in raw]
    rows.sort(key=lambda r:(-float(r["bytes"]), *(str(r[k]) for k in FIELDS[:8])))
    side="dst" if o["direction"]=="in" else "src"
    remote="src" if side=="dst" else "dst"
    pairs=list(dict.fromkeys((r["src_ip"],r["dst_ip"],r["protocol"]) for r in rows))
    checked=set(pairs[:REVERSE_CAP]);rev={};reverse_error=False
    if checked:
        try:
            sql,a=reverse_query(cfg,o,sorted(checked))
            rev={(s,d,p):(int(n),float(b)) for s,d,p,n,b in q(sql,a)}
        except Exception:
            checked=set();reverse_error=True
    ports=defaultdict(lambda:[0.,0.,0,set()])
    asns=defaultdict(lambda:[0.,0,set(),set()])
    for r in rows:
        for key in ("src", "dst"):
            r[key + "_class"] = ip_class.classify(r[key + "_ip"])
        ip=ip_address(r[side+"_ip"])
        r["network"]=next((l for n,l in nets if ip.version==n.version and ip in n),"Não classificado")
        k=(r["src_ip"],r["dst_ip"],r["protocol"])
        r["reverse"]="observado" if k in rev else "não observado" if k in checked else "não avaliado"
        r["reverse_records"],r["reverse_bytes"]=rev.get(k,(None,None))
        p=ports[(r["protocol"],r["port"])]
        p[0]+=float(r["bytes"]);p[1]+=float(r["packets"]);p[2]+=int(r["records"]);p[3].add(r[remote+"_ip"])
        a=asns[r[remote+"_asn"]];a[0]+=float(r["bytes"]);a[1]+=int(r["records"]);a[2].add(r[remote+"_ip"])
        if r[remote+"_name"]: a[3].add(r[remote+"_name"])
    secs=(o["end"]-o["start"]).total_seconds()
    records=sum(int(r["records"]) for r in rows)
    rank=sorted([(p,port,b*8/secs/1e6,pk/secs,n,len(ips)) for (p,port),(b,pk,n,ips) in ports.items()],key=lambda x:-x[2])
    asrank=sorted([(a,", ".join(sorted(names)),n,len(ips),100*n/max(1,records),b*8/secs/1e6) for a,(b,n,ips,names) in asns.items()],key=lambda x:-x[2])
    recurrence=[]
    recurrence_error=[]
    if o["src"] and o["src"].num_addresses==1:
        for proto,table in (("tcp","orby_scan_findings"),("udp","orby_udp_findings")):
            if o["protocol"] not in ("both",proto): continue
            a=[str(o["src"].network_address),o["direction"],o["start"],o["end"]]
            sql="SELECT bucket_end,kind,target_key,destinations,ports,records FROM "+table+" WHERE src_ip=%s AND direction=%s AND bucket_end>%s AND bucket_end<=%s"
            if o["port"]:
                sql+=" AND kind IN ('horizontal','smtp25','firewall') AND target_key=%s";a.append(str(o["port"]))
            try:
                recurrence.extend((t,proto.upper()+" / "+k,target,d,n,r) for t,k,target,d,n,r in q(sql+" ORDER BY bucket_end DESC LIMIT 100",tuple(a)))
            except Exception:
                recurrence_error.append(proto.upper())
        recurrence=sorted(recurrence,key=lambda x:x[0],reverse=True)[:100]
    return dict(rows=rows,sources=len({r["src_ip"] for r in rows}),destinations=len({r["dst_ip"] for r in rows}),records=records,mbps=sum(float(r["bytes"]) for r in rows)*8/secs/1e6,pps=sum(float(r["packets"]) for r in rows)/secs,rank=rank[:30],asrank=asrank[:30],pairs=len(pairs),checked=len(checked),reverse=len(rev),reverse_error=reverse_error,recurrence=recurrence,recurrence_error=recurrence_error)

def export(result, side=None):
    out=StringIO(newline="");w=csv.writer(out,delimiter=";")
    if side in ("src", "dst"):
        col = side + "_ip"
        w.writerow([col, "tipo", "familia", "registros"])
        totals = defaultdict(int)
        for row in result["rows"]:
            value = row[col]
            if ip_class.classify(value) == "invalid":
                raise ValueError("Seleção com IP ausente ou inválido. Use o CSV de evidências.")
            totals[ip_address(value)] += int(row["records"])
        for ip in sorted(totals, key=lambda v: (v.version, int(v))):
            w.writerow([str(ip), ip_class.classify(str(ip)), ip.version, totals[ip]])
        return "\ufeff"+out.getvalue()
    cols=FIELDS+("network","reverse","reverse_records","reverse_bytes","src_class","dst_class")
    w.writerow(cols)
    def safe(v):
        s="" if v is None else str(v)
        return "'"+s if s.lstrip().startswith(("=","+","-","@","\t","\r")) else s
    for r in result["rows"]: w.writerow([safe(r.get(c)) for c in cols])
    return "\ufeff"+out.getvalue()


def scope_context(cfg, profile, opts):
    """Explica a interseção com a rede local sem ampliar o escopo SQL."""
    side = "src" if opts["direction"] == "out" else "dst"
    net = opts[side]
    if net is None or net.num_addresses != 1:
        return None
    address = net.network_address
    kind = ip_class.classify(str(address))
    covered = any(address in subnet for subnet, label in networks(cfg, profile)
                  if not opts["group"] or label == opts["group"])
    compatible = (opts[side+"_class"] in ("all", kind)
                  and opts[side+"_family"] in ("all", str(address.version)))
    return dict(kind=kind, covered=covered, compatible=compatible,
                lookup=address.version == 4 and kind in ("shared", "private"), ip=str(address))
