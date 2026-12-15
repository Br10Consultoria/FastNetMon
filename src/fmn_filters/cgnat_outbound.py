"""Passive CGNAT egress investigation from existing Huawei F2. No router commands."""
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address,ip_network
from pathlib import Path
from zoneinfo import ZoneInfo
import argparse,json,math

CONFIG=Path("/etc/orbymon/cgnat-outbound.json")
WINDOW=5
LAG=5
MAX_ROWS=100000
MAX_SIGNALS=80
MAX_EVIDENCE=8
COMMON_HORIZONTAL_PORTS={"tcp":{80,443},"udp":{53,123,443}}
LIMITS={"udp_mbps":100,"tcp_mbps":200,"pps":25000,"horizontal":30,"vertical":20,
        "udp80_mbps":20,"udp80_destinations":3,
        "distributed_member_mbps":8,"distributed_total_mbps":30,"distributed_member_pps":2000,
        "distributed_total_pps":6000,"icmp_mbps":50}
def validate(cfg):
    if not isinstance(cfg,dict) or set(cfg)-{"zone","interfaces","infrastructure","limits","cgnat_pools"}:
        raise ValueError("configuracao CGNAT invalida")
    zone=ZoneInfo(cfg.get("zone","America/Bahia")).key
    interfaces=cfg.get("interfaces",[])
    if not isinstance(interfaces,list) or not 1<=len(interfaces)<=4:
        raise ValueError("configure 1-4 faces observadas")
    seen=set()
    for i in interfaces:
        if (not isinstance(i,dict) or set(i)!={"index","side","face","role","name"}
            or type(i["index"]) is not int or not 1<=i["index"]<2**32
            or i["side"] not in ("input_if","output_if") or type(i["face"]) is not int
            or i["face"] not in (0,1) or i["role"] not in ("post_nat","pre_nat")
            or not isinstance(i["name"],str) or not 1<=len(i["name"])<=80):
            raise ValueError("face CGNAT invalida")
        if i["index"] in seen: raise ValueError("ifIndex duplicado")
        seen.add(i["index"])
    infra=cfg.get("infrastructure",[])
    if not isinstance(infra,list) or len(infra)>128: raise ValueError("infraestrutura invalida")
    infra=[str(ip_network(x,strict=False)) for x in infra]
    custom=cfg.get("limits",{})
    if not isinstance(custom,dict) or set(custom)-set(LIMITS): raise ValueError("limites invalidos")
    limits={**LIMITS,**custom}
    if any(type(v) not in (int,float) or not math.isfinite(v) or not 1<=v<=1e8 for v in limits.values()):
        raise ValueError("limites invalidos")
    out=dict(zone=zone,interfaces=interfaces,infrastructure=infra,limits=limits)
    if "cgnat_pools" in cfg:
        raw=cfg["cgnat_pools"]
        if not isinstance(raw,list) or not 1<=len(raw)<=128:
            raise ValueError("pools CGNAT invalidos")
        nets=[ip_network(x) for x in raw]
        if any(n.version!=4 for n in nets):
            raise ValueError("pool CGNAT deve ser IPv4")
        if any(n.overlaps(m) for i,n in enumerate(nets) for m in nets[:i]):
            raise ValueError("pools CGNAT sobrepostos")
        out["cgnat_pools"]=[str(n) for n in nets]
    return out

def effective_pools(cfg,profile):
    return cfg.get("cgnat_pools",profile.get("cgnat_pools",[]))

def load(path=CONFIG):
    return validate(json.loads(Path(path).read_text()))

def closed_end(now=None):
    t=(now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None,second=0,microsecond=0)-timedelta(minutes=LAG)
    return t.replace(minute=t.minute//WINDOW*WINDOW)

def expected_names(begin,end,zone):
    tz=ZoneInfo(zone)
    return [(begin+timedelta(seconds=30*n)).replace(tzinfo=timezone.utc).astimezone(tz).strftime("nfcapd.%Y%m%d%H%M%S")
            for n in range(int((end-begin).total_seconds())//30)]

def coverage(cur,begin,end,zone):
    names=expected_names(begin,end,zone)
    cur.execute("SELECT file_name FROM orby_ip_ingested_files WHERE source='huawei' AND file_name IN ("+
                ",".join(["%s"]*len(names))+")",tuple(names))
    seen={r[0] for r in cur.fetchall()}
    return dict(expected=len(names),completed=len(seen),missing=[n for n in names if n not in seen])

def read_rows(cur,face,begin,end):
    # Source and time lead the primary key. One explicitly selected export face.
    sql=("SET STATEMENT max_statement_time=15 FOR SELECT bucket_utc,src_ip,dst_ip,protocol,dst_port,"
         "input_if,output_if,total_bytes,total_packets,flow_records FROM orby_ip_pairs_minute FORCE INDEX (PRIMARY)"
         " WHERE source='huawei' AND bucket_utc >= %s AND bucket_utc < %s AND "+
         face["side"]+"=%s AND netflow_direction=%s LIMIT %s")
    cur.execute(sql,(begin,end,face["index"],face["face"],MAX_ROWS+1))
    rows=cur.fetchall()
    if len(rows)>MAX_ROWS: raise RuntimeError("limite de pares excedido")
    return rows

def category(ip,face,infra,pools):
    a=ip_address(ip)
    if any(a.version==n.version and a in n for n in infra): return "infraestrutura/mascaramento"
    if face["role"]=="pre_nat" and a.version==4 and any(a in n for n in
        (ip_network("100.64.0.0/10"),ip_network("10.0.0.0/8"),ip_network("172.16.0.0/12"),ip_network("192.168.0.0/16"))):
        return "origem privada observada"
    if any(a.version==n.version and a in n for n in pools): return "CGNAT compartilhado"
    if a.version==6: return "IPv6 observado"
    return "origem IP observada"

def new_metric(): return [0.0,0.0,0]
def add(m,b,p,r):
    m[0]+=b;m[1]+=p;m[2]+=r
def metrics(m,seconds):
    b,p,r=m
    return dict(mbps=round(b*8/seconds/1e6,2),pps=round(p/seconds,1),records=r,
                bytes_per_packet=round(b/p,1) if p else None)

def analyze(rows,face,limits,infra=(),pools=(),classifier=None):
    infra=[ip_network(x) for x in infra];pools=[ip_network(x) for x in pools]
    totals=defaultdict(new_metric);mins=defaultdict(new_metric)
    groups=defaultdict(new_metric);peers=defaultdict(set);ports=defaultdict(set)
    horizontal=defaultdict(set);vertical=defaultdict(set)
    all_min=defaultdict(new_metric)
    target_minutes=defaultdict(new_metric)
    same_interface=new_metric()
    for bucket,src,dst,proto,port,inp,out,b,p,r in rows:
        proto={"6":"tcp","17":"udp"}.get(str(proto).lower(),str(proto).lower())
        port=int(port);b=float(b);p=float(p);r=int(r)
        if not math.isfinite(b) or not math.isfinite(p) or min(b,p,r)<0: raise ValueError("contadores invalidos")
        key=(str(src),proto)
        add(totals[key],b,p,r);add(mins[(key,bucket)],b,p,r);add(all_min[bucket],b,p,r)
        if int(inp)==int(out)==face["index"]: add(same_interface,b,p,r)
        add(groups[(key,str(dst),port,int(inp),int(out))],b,p,r)
        peers[key].add(str(dst));ports[key].add(port)
        if proto in ("tcp","udp") and port>0:
            horizontal[(key,port)].add(str(dst))
            vertical[(key,str(dst))].add(port)
            add(target_minutes[(bucket,proto,str(dst),port,str(src))],b,p,r)
    by_key=defaultdict(list)
    udp80_bytes=defaultdict(float)
    for (key,dst,port,inp,out),m in groups.items():
        by_key[key].append(dict(dst=dst,port=port,input_if=inp,output_if=out,**metrics(m,WINDOW*60)))
        if key[1]=="udp" and port==80: udp80_bytes[key]+=m[0]
    peak=defaultdict(list)
    for (key,bucket),m in mins.items():
        peak[key].append(dict(at=str(bucket),**metrics(m,60)))
    h=defaultdict(list);v=defaultdict(list)
    for (key,port),d in horizontal.items():
        if port not in COMMON_HORIZONTAL_PORTS.get(key[1],set()):
            h[key].append((len(d),port))
    for (key,dst),p in vertical.items(): v[key].append((len(p),dst))
    # One observation face only. A shared public IP is not an individual subscriber.
    # Group high-rate contributors to the same tuple in the same end-minute.
    target_groups=defaultdict(list)
    labels={}
    for (bucket,proto,dst,port,src),m in target_minutes.items():
        if src not in labels: labels[src]=category(src,face,infra,pools)
        if labels[src] not in ("CGNAT compartilhado","origem privada observada"):
            continue
        rate=metrics(m,60)
        if rate["mbps"]>=limits.get("distributed_member_mbps",8) or rate["pps"]>=limits.get("distributed_member_pps",2000):
            target_groups[(bucket,proto,dst,port)].append((src,m))
    correlated=defaultdict(set)
    group_targets=defaultdict(set)
    group_evidence=[]
    for (bucket,proto,dst,port),members in target_groups.items():
        if len(members)<2: continue
        total=new_metric()
        for _,m in members: add(total,*m)
        rate=metrics(total,60)
        if rate["mbps"]<limits.get("distributed_total_mbps",30) and rate["pps"]<limits.get("distributed_total_pps",6000):
            continue
        origins=frozenset(src for src,_ in members)
        group=(proto,origins)
        group_targets[group].add((dst,port))
        group_evidence.append((group,dict(at=str(bucket),dst=dst,port=port,protocol=proto,
            origins=sorted(origins)[:20],origin_count=len(origins),**rate)))
        for src in origins: correlated[(src,proto)].add(group)
    result=[]
    for key,m in totals.items():
        src,proto=key
        label=category(src,face,infra,pools)
        minute=max(peak[key],key=lambda x:x["mbps"])
        packet_peak=max(peak[key],key=lambda x:x["pps"])
        hc,hport=max(h[key],default=(0,0));vc,vdst=max(v[key],default=(0,""))
        evidence=sorted(by_key[key],key=lambda x:(-x["mbps"],-x["pps"],x["dst"],x["port"]))
        udp80=udp80_bytes[key]*8/(WINDOW*60)/1e6
        udp80_count=len(horizontal.get((key,80),()))
        signals=[]
        if proto in ("tcp","udp") and (minute["mbps"]>=limits[proto+"_mbps"] or packet_peak["pps"]>=limits["pps"]):
            signals.append("volume de saida elevado")
        if proto in ("icmp","icmp6","icmpv6") and (minute["mbps"]>=limits.get("icmp_mbps",50) or packet_peak["pps"]>=limits["pps"]):
            signals.append("volume ICMP elevado")
        if proto in ("tcp","udp") and hc>=limits["horizontal"]: signals.append("padrao horizontal")
        if proto in ("tcp","udp") and vc>=limits["vertical"]: signals.append("padrao vertical")
        if proto=="udp" and udp80>=limits["udp80_mbps"] and udp80_count>=limits["udp80_destinations"]:
            signals.append("UDP/80 volumoso em multiplos destinos")
        repeated=any(len(group_targets[g])>=2 for g in correlated.get(key,()))
        if correlated.get(key): signals.append("concentracao distribuida no mesmo destino")
        if repeated: signals.append("origens recorrentes em destinos distintos")
        severity="high" if repeated or any(s in signals for s in ("volume de saida elevado","UDP/80 volumoso em multiplos destinos","volume ICMP elevado")) else "review" if signals else "observed"
        finding=dict(src=src,protocol=proto,category=label,signals=signals,severity=severity,peak=minute,peak_pps=packet_peak,
                           destinations=len(peers[key]),ports=len(ports[key]),horizontal=dict(count=hc,port=hport),
                           vertical=dict(count=vc,dst=vdst),udp80_mbps=round(udp80,2),
                           udp80_destinations=udp80_count,**metrics(m,WINDOW*60),
                           evidence=evidence[:MAX_EVIDENCE],evidence_limited=len(evidence)>MAX_EVIDENCE)
        if classifier is not None: classifier(finding)
        result.append(finding)
    # All signals count, bounded UI. Rank suspicious first, then observed traffic.
    result.sort(key=lambda x:({"high":0,"review":1,"observed":2}[x["severity"]],-x["peak"]["mbps"],-x["peak_pps"]["pps"],x["src"]))
    count=sum(bool(x["signals"]) for x in result)
    groups_rank=sorted((dict(e,common_targets=len(group_targets[g])) for g,e in group_evidence),
                       key=lambda e:(-e["common_targets"],-e["mbps"],-e["pps"],e["at"],e["dst"]))
    return dict(same_interface=metrics(same_interface,WINDOW*60),distributed=groups_rank[:20],distributed_limited=len(groups_rank)>20,observed=len(rows),origins=len({x["src"] for x in result}),signals=count,
                limited=len(result)>MAX_SIGNALS,rank=result[:MAX_SIGNALS],
                minutes=[dict(at=str(t),**metrics(m,60)) for t,m in sorted(all_min.items())])

def summary_rows(report,end):
    if report.get("state")!="observed" or report["interface"]["role"]!="post_nat":
        return []
    rows=[]
    for f in report.get("rank",[]):
        if not f.get("signals") or not ip_address(f["src"]).is_global: continue
        rows.append((end,report["interface"]["index"],f["src"],f["protocol"],
                     f.get("severity","review"),f["category"],f["peak"]["mbps"],
                     f["peak_pps"]["pps"],"; ".join(f["signals"])[:512]))
    return rows

def persist(db,report,end):
    # Preserve successful raw evidence against incomplete or historical replay.
    with db.cursor() as cur:
        cur.execute("""INSERT INTO orby_cgnat_outbound_windows
(bucket_end,if_index,state,signals,detail,checked_at) VALUES (%s,%s,%s,%s,%s,UTC_TIMESTAMP())
ON DUPLICATE KEY UPDATE detail=IF(state='observed' AND (VALUES(state)!='observed' OR (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.engine')),'')='raw_v1' AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT(VALUES(detail),'$.engine')),'')!='raw_v1')),detail,VALUES(detail)),
signals=IF(state='observed' AND (VALUES(state)!='observed' OR (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.engine')),'')='raw_v1' AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT(VALUES(detail),'$.engine')),'')!='raw_v1')),signals,VALUES(signals)),
checked_at=IF(state='observed' AND (VALUES(state)!='observed' OR (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.engine')),'')='raw_v1' AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT(VALUES(detail),'$.engine')),'')!='raw_v1')),checked_at,VALUES(checked_at)),
state=IF(state='observed' AND (VALUES(state)!='observed' OR (COALESCE(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.engine')),'')='raw_v1' AND COALESCE(JSON_UNQUOTE(JSON_EXTRACT(VALUES(detail),'$.engine')),'')!='raw_v1')),state,VALUES(state))""",
                    (end,report["interface"]["index"],report["state"],report["signals"],json.dumps(report,ensure_ascii=False,allow_nan=False)))
        # Rebuild the compact summary from the accepted row, not from a rejected replay.
        cur.execute("SELECT detail FROM orby_cgnat_outbound_windows WHERE bucket_end=%s AND if_index=%s",
                    (end,report["interface"]["index"]))
        accepted=json.loads(cur.fetchone()[0])
        cur.execute("DELETE FROM orby_cgnat_signal_summary WHERE bucket_end=%s AND if_index=%s",
                    (end,report["interface"]["index"]))
        rows=summary_rows(accepted,end)
        if rows:
            cur.executemany("""INSERT INTO orby_cgnat_signal_summary
(bucket_end,if_index,src_ip,protocol,severity,category,peak_mbps,peak_pps,signals)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",rows)
        cur.execute("DELETE FROM orby_cgnat_signal_summary WHERE bucket_end < UTC_TIMESTAMP()-INTERVAL 7 DAY LIMIT 1000")
        cur.execute("DELETE FROM orby_cgnat_outbound_windows WHERE bucket_end < UTC_TIMESTAMP()-INTERVAL 7 DAY LIMIT 1000")
    db.commit()

def run(db,cfg,end,dry=False,pools=()):
    begin=end-timedelta(minutes=WINDOW)
    results=[]
    for face in cfg["interfaces"]:
        report=dict(interface=face,begin=str(begin),end=str(end),state="incomplete",
                    coverage={},reason="",signals=0,rank=[],minutes=[],observed=0,limits=cfg["limits"])
        try:
            with db.cursor() as cur:
                report["coverage"]=coverage(cur,begin,end,cfg["zone"])
                if report["coverage"]["missing"]:
                    report["reason"]="arquivos da janela ainda nao importados ou ausentes"
                else:
                    rows=read_rows(cur,face,begin,end)
                    report.update(analyze(rows,face,cfg["limits"],cfg["infrastructure"],pools))
                    report["state"]="observed" if rows else "no_observations"
                    if not rows: report["reason"]="sem fluxos na face; cobertura da interface nao comprovada"
            db.rollback()
        except Exception as exc:
            db.rollback()
            report["state"]="error";report["reason"]="consulta/limite: "+type(exc).__name__
            print("CGNAT OUT erro",face["index"],type(exc).__name__,flush=True)
        if not dry: persist(db,report,end)
        results.append(report)
        print("CGNAT OUT UTC",end,face["index"],report["state"],"pares",report["observed"],"sinais",report["signals"],flush=True)
    return results

def main(argv=None):
    from .mysql_sink import connection_from_env
    from .bidir_config import read_config,load_profile
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",default=str(CONFIG));p.add_argument("--end",help="fim UTC ISO com fuso, alinhado em 5 min")
    p.add_argument("--dry-run",action="store_true");p.add_argument("--json",action="store_true")
    a=p.parse_args(argv)
    cfg=load(a.config);end=closed_end()
    if a.end:
        t=datetime.fromisoformat(a.end.replace("Z","+00:00"))
        if t.tzinfo is None: p.error("informe fuso")
        t=t.astimezone(timezone.utc).replace(tzinfo=None)
        if t.minute%WINDOW or t.second or t.microsecond or not end-timedelta(days=7)<t<=end:
            p.error("janela fechada, alinhada e nos ultimos 7 dias")
        end=t
    bidir=read_config("/etc/orbymon/bidir.json");profile=load_profile(bidir)
    cfg["infrastructure"]+=profile.get("infrastructure_public_cidrs",[])+bidir.get("extra_infrastructure_cidrs",[])
    pools=effective_pools(cfg,profile)
    db=connection_from_env(read_timeout=25,write_timeout=25)
    try:
        results=run(db,cfg,end,a.dry_run,pools)
        # Revisit the previous closed window once to handle ordinary late exports.
        # Never run a catch-up loop automatically or replace a successful result with a failed retry.
        if not a.end and not a.dry_run and not any(r["state"]=="error" for r in results):
            earlier=end-timedelta(minutes=WINDOW)
            results+=run(db,cfg,earlier,False,pools)
    finally: db.close()
    if a.json: print(json.dumps(results,ensure_ascii=False,allow_nan=False))
    return int(any(r["state"]=="error" for r in results))
if __name__=="__main__": raise SystemExit(main())
