"""Bounded passive Huawei raw-flow investigation; no dependency on F2 import."""
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
from pathlib import Path
import argparse,json,time,os
from . import cgnat_outbound as c
from .ingest_nfcapd import decode_file,ROOT
from .parsers import parse_record
from . import cgnat_private as private

LAG=3
LOOKAHEAD=2
MAX_PORT_EVIDENCE=20

def live_end(now=None):
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None,second=0,microsecond=0)-timedelta(minutes=LAG)

def utc(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat(timespec="milliseconds")

def extract(raw,begin,end,face,ip=None,include_flags=False):
    e=parse_record(raw,assume_utc=True)
    if e is None or e.kind!="flow": return None
    if getattr(e,face["side"])!=face["index"] or raw.get("direction") is None or int(raw["direction"])!=face["face"]: return None
    bucket=datetime.fromtimestamp(e.end,timezone.utc).replace(tzinfo=None,second=0,microsecond=0)
    if not begin<=bucket<end: return None
    src=str(ip_address(e.src_ip));dst=str(ip_address(e.dst_ip))
    if ip is not None and src!=ip: return None
    row=(bucket,src,dst,e.protocol,e.dst_port,e.input_if,e.output_if,e.bytes,e.packets,1)
    # Zero or absent port is never usable for deterministic NAT attribution.
    port=e.src_port if e.protocol in ("tcp","udp") and 1<=e.src_port<=65535 else None
    evidence=(row,port,e.start,e.end)
    return evidence+(e.tcp_flags,) if include_flags else evidence

def analyze_events(events,face,cfg,pools,private_summary=None):
    report=c.analyze([x[0] for x in events],face,cfg["limits"],cfg["infrastructure"],pools,
                     classifier=private.public_classifier(events,cfg["limits"],private_summary))
    ranked={(x["src"],x["protocol"]):x for x in report["rank"]}
    by_tuple=defaultdict(dict);by_port=defaultdict(dict);missing=defaultdict(int)
    for event in events:
        row,sport,first,last=event[:4]
        _,src,dst,proto,dport,inp,out,b,p,r=row
        key=(src,proto)
        if key not in ranked or proto not in ("tcp","udp"): continue
        if sport is None:
            missing[key]+=1
            continue
        for store,k in ((by_tuple,(sport,dst,dport,inp,out)),(by_port,sport)):
            entry=store[key].setdefault(k,[c.new_metric(),first,last])
            c.add(entry[0],b,p,r);entry[1]=min(entry[1],first);entry[2]=max(entry[2],last)
    def sort(items):
        return sorted(items,key=lambda kv:(-kv[1][0][0],-kv[1][0][1],kv[0]))
    for key,x in ranked.items():
        tuples=sort(by_tuple[key].items());ports=sort(by_port[key].items())
        x["source_port_missing_records"]=missing[key]
        x["source_port_count"]=len(ports)
        x["source_ports_limited"]=len(tuples)>MAX_PORT_EVIDENCE or len(ports)>MAX_PORT_EVIDENCE
        x["source_ports"]=[dict(src_port=k,first_utc=utc(v[1]),last_utc=utc(v[2]),**c.metrics(v[0],c.WINDOW*60)) for k,v in ports[:MAX_PORT_EVIDENCE]]
        x["port_evidence"]=[dict(src_port=k[0],dst=k[1],dst_port=k[2],input_if=k[3],output_if=k[4],
            first_utc=utc(v[1]),last_utc=utc(v[2]),**c.metrics(v[0],c.WINDOW*60)) for k,v in tuples[:MAX_PORT_EVIDENCE]]
    report["signals"]=max(report["signals"],sum(bool(x["signals"]) for x in report["rank"]))
    return report

def collect(cfg,end,folder=None,now=None,ip=None,decoder=decode_file,snapshot=None,private_reports=None):
    begin=end-timedelta(minutes=c.WINDOW)
    folder=Path(folder) if folder is not None else ROOT/"huawei"
    now=time.time() if now is None else now
    names=c.expected_names(begin,end+timedelta(minutes=LOOKAHEAD),cfg["zone"])
    coverage=dict(expected=len(names),completed=0,missing=[],errors=[])
    events={face["index"]:[] for face in cfg["interfaces"]}
    overflow=set()
    for name in names:
        path=folder/name
        try:
            st=path.stat()
            if path.is_symlink() or not path.is_file() or st.st_size<=0 or now-st.st_mtime<45:
                coverage["missing"].append(name);continue
        except FileNotFoundError:
            coverage["missing"].append(name);continue
        try:
            _,records,_=decoder(path,now,max_flow_age_hours=52)
            for raw in records:
                for face in cfg["interfaces"]:
                    index=face["index"]
                    if index in overflow: continue
                    event=extract(raw,begin,end,face,ip,include_flags=True)
                    if event is not None:
                        if len(events[index])>=c.MAX_ROWS:
                            overflow.add(index);events[index].clear()
                        else: events[index].append(event)
            coverage["completed"]+=1
        except Exception as exc:
            # Never advertise a complete window when a decoder failed.
            coverage["errors"].append(dict(file=name,error=type(exc).__name__))
    reports=[]
    for face in cfg["interfaces"]:
        index=face["index"]
        incomplete=bool(coverage["missing"] or coverage["errors"])
        report=dict(engine="raw_v1",interface=face,begin=str(begin),end=str(end),
            state="incomplete" if incomplete else "no_observations",coverage=coverage,
            reason="arquivos da janela ou margem de exportacao ausentes/falhos" if incomplete else "sem fluxos na face",
            signals=0,rank=[],minutes=[],observed=0,limits=cfg["limits"])
        if index in overflow:
            report.update(state="error",reason="limite de registros excedido")
        elif events[index]:
            private_summary=None
            if snapshot is not None and face["role"]=="post_nat" and not incomplete:
                try:
                    pr,private_summary=private.analyze_private(events[index],face,cfg,snapshot)
                    if private_reports is not None: private_reports[index]=pr
                    report["netmap_status"]={k:pr[k] for k in ("state","eligible_records","mapped_records","mapping_states","valid_until")}
                except (OSError,ValueError,TypeError,KeyError) as exc:
                    report["netmap_status"]={"state":"error","reason":type(exc).__name__}
            report.update(analyze_events(events[index],face,cfg,cfg.get("cgnat_pools",[]),private_summary))
            if not incomplete: report.update(state="observed",reason="")
        reports.append(report)
    return reports

def recurrence(db,report,end):
    # At most twelve prior nonoverlapping windows; ranks are bounded, not an exhaustive history.
    with db.cursor() as cur:
        cur.execute("""SET STATEMENT max_statement_time=5 FOR SELECT bucket_end,detail
FROM orby_cgnat_outbound_windows WHERE if_index=%s AND bucket_end BETWEEN %s AND %s
AND state='observed' AND MOD(MINUTE(bucket_end),5)=MOD(%s,5) ORDER BY bucket_end DESC LIMIT 12""",
        (report["interface"]["index"],end-timedelta(hours=1),end-timedelta(minutes=c.WINDOW),end.minute))
        previous=cur.fetchall()
    selected=[];limit=end
    for t,detail in previous:
        if t>limit-timedelta(minutes=c.WINDOW): continue
        selected.append(json.loads(detail));limit=t
        if len(selected)>=12: break
    for x in report["rank"]:
        if not x["signals"]: continue
        k=(x["src"],x["protocol"]);pairs={(e["dst"],e["port"]) for e in x["evidence"]}
        matched=0;same=set()
        for r in selected:
            for f in r.get("rank",[]):
                if (f["src"],f["protocol"])==k and f.get("signals"):
                    matched+=1;same.update(pairs & {(e["dst"],e["port"]) for e in f["evidence"]});break
        x["recurrence"]=dict(previous_windows=matched,available_windows=len(selected),common_destinations=len(same))

def main(argv=None):
    from .bidir_config import read_config,load_profile
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--end",help="fim da janela de 5 min, ISO com fuso e minuto inteiro")
    p.add_argument("--dry-run",action="store_true");p.add_argument("--json",action="store_true")
    p.add_argument("--ip",help="origem exata; somente dry-run")
    p.add_argument("--netmap-snapshot",help="snapshot NETMAP revisado; somente investigacao local dry-run")
    p.add_argument("--netmap-managed",action="store_true",help="usa versão do painel vigente na janela; dry-run com credenciais locais do pipeline")
    p.add_argument("--private-summary",action="store_true",help="omite a listagem antiga de todas as portas; exige snapshot e dry-run")
    p.add_argument("--ports",action="store_true",help="imprime evidencias de porta de origem para --ip")
    a=p.parse_args(argv);end=live_end()
    if a.netmap_managed and (not a.dry_run or a.netmap_snapshot): p.error("--netmap-managed exige dry-run e exclui --netmap-snapshot")
    if a.private_summary and not ((a.netmap_snapshot or a.netmap_managed) and a.dry_run): p.error("--private-summary exige snapshot e dry-run")
    if a.netmap_snapshot and not a.dry_run: p.error("--netmap-snapshot exige --dry-run")
    if a.ip and not a.dry_run: p.error("--ip exige --dry-run")
    if a.ports and not a.ip: p.error("--ports exige --ip")
    if a.end:
        t=datetime.fromisoformat(a.end.replace("Z","+00:00"))
        if t.tzinfo is None: p.error("informe fuso")
        t=t.astimezone(timezone.utc).replace(tzinfo=None)
        if t.second or t.microsecond or not end-timedelta(hours=48)<t<=end: p.error("janela fechada nos ultimos 48h")
        end=t
    cfg=c.load();bidir=read_config("/etc/orbymon/bidir.json");profile=load_profile(bidir)
    cfg["infrastructure"]+=profile.get("infrastructure_public_cidrs",[])+bidir.get("extra_infrastructure_cidrs",[])
    cfg["cgnat_pools"]=c.effective_pools(cfg,profile)
    snapshot=None
    snapshot_path=a.netmap_snapshot or (os.environ.get("ORBYMON_NETMAP_SNAPSHOT") if not a.dry_run else None)
    managed=False
    managed_error=False
    if not a.dry_run or a.netmap_managed:
        try:
            from .mysql_sink import connection_from_env
            from .netmap_versions import select_snapshot
            netdb=connection_from_env(read_timeout=5,write_timeout=5)
            try: managed,snapshot=select_snapshot(netdb,end)
            finally: netdb.close()
        except Exception as exc:
            # Do not silently fall back to a stale local mapping after panel activation.
            managed_error=True
            print("NETMAP versoes indisponiveis:",type(exc).__name__,flush=True)
        if a.netmap_managed and snapshot is None:
            print("NETMAP sem versao vigente na janela",flush=True)
            return 1
    if snapshot_path and not managed and not managed_error:
        from .netmap_lookup import load_snapshot
        try:
            snapshot=load_snapshot(snapshot_path)
            if not a.dry_run and snapshot[1]<=datetime.now(timezone.utc)+timedelta(days=1):
                print("AVISO NETMAP vigencia termina em",snapshot[1].isoformat(),flush=True)
        except (OSError,ValueError,TypeError,KeyError) as exc:
            print("NETMAP indisponivel:",type(exc).__name__,flush=True)
            if a.netmap_snapshot: return 1
    private_reports={}
    reports=collect(cfg,end,ip=str(ip_address(a.ip)) if a.ip else None,
                    snapshot=snapshot,private_reports=private_reports)
    if (snapshot_path or managed or managed_error) and snapshot is None:
        for r in reports: r["netmap_status"]={"state":"unavailable"}
    for r in reports:
        pr=private_reports.get(r["interface"]["index"])
        if pr is not None:
            print("NETMAP analise privada",r["interface"]["index"],pr["state"],
                  "mapeados",pr["mapped_records"],"/",pr["eligible_records"],
                  "sinais",pr["signals"],"vigencia",pr["valid_until"],flush=True)
            if a.dry_run:
                r["private_analysis"]=pr
                if not a.json:
                    for f in pr["rank"]:
                        if f["signals"]:
                            print("NETMAP privado",f["src"],f["protocol"],f["classification"],
                                  f["peak"]["mbps"],"Mbps",f["peak_pps"]["pps"],"PPS",flush=True)
    if (a.netmap_snapshot or a.netmap_managed) and not a.private_summary:
        from .netmap_lookup import annotate_report
        for r in reports:
            r["netmap_evidence"]=annotate_report(r,snapshot)
            if not a.json:
                for e in r["netmap_evidence"]:
                    print("NETMAP candidato",e["public_ip"],e["src_port"],e["protocol"],
                          e["first_utc"],e["last_utc"],e["netmap_candidate"],flush=True)
    # Production opt-in: retain legacy local tuple evidence without private IDs in the public report.
    if not a.dry_run and snapshot is not None:
        try:
            from .netmap_lookup import archive_report
            for r in reports:
                count=archive_report(r,snapshot,"/var/lib/orbymon-netmap")
                print("NETMAP evidencias locais",r["interface"]["index"],count,flush=True)
        except (OSError,ValueError,TypeError,KeyError) as exc:
            print("NETMAP indisponivel:",type(exc).__name__,flush=True)
    for r in reports:
        print("CGNAT LIVE UTC",end,r["interface"]["index"],r["state"],"arquivos",
            r["coverage"]["completed"],"/",r["coverage"]["expected"],"registros",r["observed"],"sinais",r["signals"],flush=True)
        for g in r.get("distributed",[]):
            print("CGNAT LIVE distribuido",g["at"],g["protocol"],g["dst"],g["port"],g["origin_count"],"origens",g["mbps"],"Mbps",g["pps"],"PPS",flush=True)
        for x in r["rank"]:
            if x.get("severity")=="high":
                print("CGNAT LIVE candidato",x["src"],x["protocol"],x["peak"]["mbps"],"Mbps",
                      x["peak_pps"]["pps"],"PPS",flush=True)
        if a.ports:
            print("ORIGEM PUBLICA\tPROTO\tPORTA ORIGEM\tDESTINO\tPORTA DESTINO\tMBPS MEDIOS\tPRIMEIRO UTC\tULTIMO UTC",flush=True)
            for x in r["rank"]:
                for e in x["port_evidence"]:
                    print(x["src"],x["protocol"],e["src_port"],e["dst"],e["dst_port"],e["mbps"],e["first_utc"],e["last_utc"],sep="\t",flush=True)
                print("PORTAS",x["src"],x["protocol"],"distintas",x["source_port_count"],
                      "sem porta",x["source_port_missing_records"],"ranking limitado",x["source_ports_limited"],flush=True)
                for e in x["source_ports"]:
                    print("TOTAL PORTA",x["src"],x["protocol"],e["src_port"],e["mbps"],"Mbps",e["records"],"registros",flush=True)
    if a.json: print(json.dumps(reports,ensure_ascii=False,allow_nan=False),flush=True)
    if not a.dry_run:
        from .mysql_sink import connection_from_env
        db=connection_from_env(read_timeout=10,write_timeout=10)
        try:
            for r in reports:
                if r["state"]=="observed":
                    try: recurrence(db,r,end)
                    except Exception:
                        db.rollback()
                        print("CGNAT LIVE recorrencia indisponivel",flush=True)
                c.persist(db,r,end)
                pr=private_reports.get(r["interface"]["index"])
                if pr is not None and r["state"]=="observed":
                    try:
                        private.add_context(db,pr,end,r["interface"]["index"])
                    except Exception:
                        db.rollback()
                        print("NETMAP historico indisponivel",flush=True)
                    try:
                        private.enrich_destinations(db,pr,end,os.environ.get("ORBYMON_ASN_MMDB"))
                    except Exception:
                        db.rollback()
                        pr["reputation_context"]="unavailable"
                    # A telemetria de portas tem tabela própria e não aumenta
                    # o JSON privado persistido a cada 5 min.
                    port_data=pr.pop("port_activity",None)
                    # Amostras de portas persistidas apenas a cada 5 minutos
                    # (a coleta live segue executando a cada minuto).
                    if port_data and not port_data.get("capped") and end.minute%5==0:
                        try:
                            from .cgnat_port_activity import persist as save_port_activity
                            count=save_port_activity(db,
                                {"port_activity":port_data,"valid_from":pr["valid_from"]},
                                end,r["interface"]["index"])
                            print("PORTAS NETMAP: grupos=%d (distintas observadas, nao sessoes NAT)"%count,flush=True)
                        except Exception as exc:
                            db.rollback()
                            print("PORTAS NETMAP indisponivel:",type(exc).__name__,flush=True)
                    elif port_data and port_data.get("capped"):
                        print("PORTAS NETMAP: limite excedido, sem amostra desta janela",flush=True)
                    try:
                        private.persist(db,pr,end,r["interface"]["index"])
                    except Exception as exc:
                        db.rollback()
                        print("NETMAP painel privado indisponivel:",type(exc).__name__,flush=True)
            if snapshot_path or managed:
                try:
                    private.prune(db)
                except Exception:
                    db.rollback()
                    print("NETMAP retencao privada indisponivel",flush=True)
        finally: db.close()
    return int(any(r["state"]=="error" for r in reports))
if __name__=="__main__": raise SystemExit(main())
