"""Classify observed CGNAT tuples by reviewed NETMAP before aggregation.
Private results are separate from public summaries. All rates are sampled
flow estimates grouped by end minute, not packet captures.
"""
from collections import defaultdict
from datetime import timedelta
from ipaddress import ip_network
import json
from . import cgnat_outbound as c
from .netmap_lookup import lookup,FOREVER
from .cgnat_port_activity import Collector as PortActivityCollector

def metadata(events):
    flags=defaultdict(lambda:defaultdict(c.new_metric))
    https=defaultdict(c.new_metric)
    uncommon=set()
    for event in events:
        row=event[0]
        t,src,dst,proto,port,inp,out,b,p,r=row
        key=(src,proto)
        if proto=="tcp" and len(event)>4 and event[4] in ("S","A","R"):
            c.add(flags[key][(t,event[4])],b,p,r)
        if proto=="tcp" and port==443:
            c.add(https[key],b,p,r)
        if proto in ("tcp","udp") and port>0 and port not in c.COMMON_HORIZONTAL_PORTS.get(proto,set()):
            uncommon.add(key)
    return flags,https,uncommon

def classifier(events,limits):
    flags,https,uncommon=metadata(events)
    def classify(x):
        key=(x["src"],x["protocol"])
        proto=key[1]
        signals=x["signals"]
        rates={flag:max((c.metrics(m,60) for (t,f),m in flags[key].items() if f==flag),
                        key=lambda m:m["pps"],default=None) for flag in ("S","A","R")} if proto=="tcp" else {}
        x["tcp_flag_evidence"]=rates
        strong=[]
        for flag,label in (("S","SYN"),("A","ACK"),("R","RST")):
            rate=rates.get(flag)
            if rate and rate["pps"]>=limits["pps"]:
                signals.append("PPS elevado em registros TCP "+label)
                if flag!="A" or (rate["bytes_per_packet"] is not None and rate["bytes_per_packet"]<=256):
                    strong.append("flags")
        pp=x["peak_pps"]
        small=pp["bytes_per_packet"] is not None and pp["bytes_per_packet"]<=256
        if pp["pps"]>=limits["pps"] and small:
            signals.append("PPS elevado com pacotes pequenos (estimativa)")
            strong.append("pps")
        if "UDP/80 volumoso em multiplos destinos" in signals:
            strong.append("udp80")
        if "volume ICMP elevado" in signals:
            strong.append("icmp")
        if "origens recorrentes em destinos distintos" in signals and key in uncommon:
            strong.append("distributed")
        if "padrao horizontal" in signals and "padrao vertical" in signals:
            strong.append("scan")
        # Large TCP/443 transfers to few endpoints are compatible with upload,
        # not proof of a benign application. Never override strong evidence.
        total_bytes=x["mbps"]*c.WINDOW*60*1e6/8
        bulk=(proto=="tcp" and total_bytes>0 and https[key][0]>=.95*total_bytes
              and x["destinations"]<=8 and (x["bytes_per_packet"] or 0)>=1000
              and (pp["bytes_per_packet"] or 0)>=1000
              and not any(s.startswith("padrao ") for s in signals))
        x["strong_indicators"]=sorted(set(strong))
        if strong:
            x.update(severity="high",classification="possible_attack")
        elif signals:
            x.update(severity="review",classification="bulk_compatible" if bulk else "traffic_review")
            if bulk:
                signals.append("perfil compativel com transferencia TCP/443; nao confirmado")
        else:
            x.update(severity="observed",classification="observed")
    return classify

def analyze_private(events,face,cfg,snapshot):
    pools=[ip_network(n) for n in cfg.get("cgnat_pools",[])]
    infra=[ip_network(n) for n in cfg["infrastructure"]]
    start,end,rules=snapshot
    start_ts,end_ts=start.timestamp(),end.timestamp()
    cache={}
    labels={}
    private=[]
    coverage=defaultdict(lambda:dict(records=0,mapped=0,bytes=0.0,mapped_bytes=0.0))
    public_keys=defaultdict(set)
    high_public=set()
    private_counts=defaultdict(int)
    states=defaultdict(int)
    port_activity=PortActivityCollector(snapshot)
    for event in events:
        row,sport,first,last=event[:4]
        _,src,dst,proto,dport,_,_,b,packets,r=row
        key=(src,proto)
        if src not in labels: labels[src]=c.category(src,face,infra,pools)
        if labels[src]!="CGNAT compartilhado":
            continue
        cv=coverage[key];cv["records"]+=r;cv["bytes"]+=b
        if proto not in ("tcp","udp") or sport is None:
            states["missing_transport"]+=r;continue
        if not start_ts<=first<=last<end_ts:
            states["outside_validity"]+=r;continue
        k=(src,sport,proto)
        if k not in cache:
            cache[k]=lookup(snapshot,src,sport,proto,start.isoformat())
        result=cache[k]
        states[result["state"]]+=r
        if result["state"]!="candidate":
            continue
        ip=result["candidates"][0]
        port_activity.add(ip, src, proto, sport)
        port_activity.observe_destination(ip, src, proto, sport, dst, dport,
                                          b, packets, first, last,
                                          tcp_flags=event[4] if len(event)>4 else "")
        cv["mapped"]+=r;cv["mapped_bytes"]+=b
        public_keys[(ip,proto)].add(key)
        private.append(((row[0],ip,*row[2:]),*event[1:]))
    private_face={**face,"role":"pre_nat"}
    classify=classifier(private,cfg["limits"])
    def classify_private(x):
        classify(x)
        keys=public_keys[(x["src"],x["protocol"])]
        x["public_ips"]=sorted(k[0] for k in keys)
        if x["signals"]:
            for key in keys: private_counts[key]+=1
        if x["severity"]=="high": high_public.update(keys)
    result=c.analyze([e[0] for e in private],private_face,cfg["limits"],classifier=classify_private)
    # Retain original public source ports only for the ranked private origins.
    ranked={(x["src"],x["protocol"]):x for x in result["rank"] if x["signals"]}
    tuples=defaultdict(dict)
    for original in events:
        row,sport,first,last=original[:4]
        _,src,dst,proto,port,inp,out,b,p,r=row
        match=cache.get((src,sport,proto))
        if not match or match["state"]!="candidate" or not start_ts<=first<=last<end_ts:
            continue
        key=(match["candidates"][0],proto)
        if key not in ranked: continue
        entry=tuples[key].setdefault((src,sport,dst,port),[c.new_metric(),first,last])
        c.add(entry[0],b,p,r)
        entry[1]=min(entry[1],first);entry[2]=max(entry[2],last)
    from datetime import datetime,timezone
    for key,f in ranked.items():
        ordered=sorted(tuples[key].items(),key=lambda kv:(-kv[1][0][0],-kv[1][0][1],kv[0]))
        f["port_evidence"]=[dict(public_ip=k[0],src_port=k[1],dst=k[2],dst_port=k[3],
            first_utc=datetime.fromtimestamp(v[1],timezone.utc).isoformat(),
            last_utc=datetime.fromtimestamp(v[2],timezone.utc).isoformat(),
            **c.metrics(v[0],c.WINDOW*60)) for k,v in ordered[:8]]
        f["port_evidence_limited"]=len(ordered)>8
    result["port_activity"]=port_activity.summarize()
    result.update(state="observed" if private else "no_mapping",basis="reviewed_netmap",
                  mapping_states=dict(states),eligible_records=sum(v["records"] for v in coverage.values()),
                  mapped_records=sum(v["mapped"] for v in coverage.values()),
                  valid_from=start.isoformat(),valid_until="indeterminado" if end==FOREVER else end.isoformat())
    public={}
    for key,v in coverage.items():
        public[key]=dict(records=v["records"],mapped_records=v["mapped"],
                         mapped_bytes_pct=round(100*v["mapped_bytes"]/v["bytes"],2) if v["bytes"] else None,
                         private_signals=private_counts[key],private_high=key in high_public,
                         fully_mapped=v["mapped"]==v["records"])
    return result,public

def public_classifier(events,limits,private_summary=None):
    classify=classifier(events,limits)
    def apply(x):
        classify(x)
        if private_summary is None: return
        info=private_summary.get((x["src"],x["protocol"]))
        if info is None: return
        x["netmap_coverage"]=info
        if info["private_high"]:
            x["severity"]="high"
            x["classification"]="private_candidate"
            x["signals"].append("sinal de alta prioridade em origem privada mapeada")
        elif info["fully_mapped"] and x["severity"]=="high":
            # Shared aggregate alone cannot identify a single high-risk subscriber.
            if set(x["strong_indicators"]) & {"flags","pps","icmp"}:
                # Aggregate packet pressure remains operationally relevant even
                # when each mapped client is below its own threshold.
                x["classification"]="shared_aggregate_candidate"
            else:
                x["severity"]="review"
                x["classification"]="shared_aggregate_review"
        # Partial/unresolved coverage never suppresses a strong public signal.
    return apply

def add_context(db,report,end,index):
    """Bounded, nonoverlapping historical context; absent rank is not zero."""
    from statistics import median
    with db.cursor() as cur:
        cur.execute("""SET STATEMENT max_statement_time=5 FOR SELECT detail
FROM orbymon_private.orby_cgnat_private_windows WHERE if_index=%s AND bucket_end BETWEEN %s AND %s
AND MOD(MINUTE(bucket_end),5)=MOD(%s,5) ORDER BY bucket_end DESC LIMIT 12""",
                    (index,end-timedelta(hours=1),end-timedelta(minutes=5),end.minute))
        previous=[json.loads(r[0]) for r in cur.fetchall()]
    by_key=defaultdict(list)
    for r in previous:
        if r.get("state")!="observed": continue
        for f in r.get("rank",[]):
            by_key[(f["src"],f["protocol"])].append(f)
    for f in report["rank"]:
        hist=by_key[(f["src"],f["protocol"])]
        f["history"]=dict(observed_windows=len(hist),available_windows=len(previous),
                          median_peak_mbps=round(median(x["peak"]["mbps"] for x in hist),2) if hist else None,
                          median_peak_pps=round(median(x["peak_pps"]["pps"] for x in hist),1) if hist else None)

def enrich_destinations(db,report,end,asn_mmdb=None):
    """Optional local ASN and existing threat-hit context; never an allowlist.
    Only inspect a bounded set of leading tuples of signaled origins.
    A matching threat hit is context about the remote tuple, not proof this
    subscriber was the client in that separate detector.
    """
    evidence=defaultdict(list)
    for f in report["rank"]:
        if not f["signals"]: continue
        for e in f["evidence"]:
            key=(e["dst"],f["protocol"],e["port"])
            if key not in evidence and len(evidence)>=40: continue
            evidence[key].append(e)
    if not evidence: return
    if asn_mmdb:
        from .enrichment import Enricher
        try:
            geo=Enricher(asn_mmdb)
            try:
                for (dst,proto,port),items in evidence.items():
                    info=geo.lookup(dst)
                    for e in items:
                        if info.get("asn"):
                            e.update(asn=info["asn"],asn_name=info.get("asn_name","")[:255])
            finally: geo.close()
        except Exception:
            report["asn_context"]="unavailable"
    ips=sorted({k[0] for k in evidence})
    with db.cursor() as cur:
        cur.execute("SET STATEMENT max_statement_time=3 FOR SELECT DISTINCT remote_ip,protocol,remote_port,category "
                    "FROM orby_threat_hits WHERE remote_ip IN ("+",".join(["%s"]*len(ips))+") "
                    "AND first_seen<%s AND last_seen>=%s LIMIT 200",
                    (*ips,end,end-timedelta(minutes=5)))
        rows=cur.fetchall()
    hits=defaultdict(set)
    for dst,proto,port,category in rows:
        if category in ("bot","reputacao"):
            hits[(dst,proto,int(port))].add(category)
    for key,items in evidence.items():
        if key in hits:
            for e in items: e["reputation_context"]="destino/porta com historico de ameaca em intervalo sobreposto: "+", ".join(sorted(hits[key]))
    report["reputation_context"]="observed_hits_only"

def persist(db,report,end,index):
    # Separate restricted table; not part of Grafana summaries or Telegram payloads.
    with db.cursor() as cur:
        cur.execute("""INSERT INTO orbymon_private.orby_cgnat_private_windows(bucket_end,if_index,detail)
VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE detail=VALUES(detail)""",
                    (end,index,json.dumps(report,ensure_ascii=False,allow_nan=False)))
    db.commit()

def prune(db):
    with db.cursor() as cur:
        cur.execute("DELETE FROM orbymon_private.orby_cgnat_private_windows WHERE bucket_end<UTC_TIMESTAMP()-INTERVAL 7 DAY LIMIT 1000")
    db.commit()
