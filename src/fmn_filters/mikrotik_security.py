"""Passive MikroTik NAT security pilot. Closed export cohorts, no ERP or mitigation."""
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from zoneinfo import ZoneInfo
from pathlib import Path
import argparse,fcntl,json,os,re,tempfile,time
from . import mikrotik_nat as nat,mikrotik_nat_setup as setup,threat_intel as ti
from .admin.config_store import read_env

ROOT=Path("/var/lib/orbymon/nat-security")
POLICY=Path("/etc/orbymon/nat-security.json")
FEEDS=Path(ti.STATE_DIR)
LIMIT_GROUPS=100000
LIMIT_REMOTES=100000
LIMIT_MATCHES=256
LIMIT_FINDINGS=1000
EVIDENCE=10
DEFAULT=dict(zone="America/Bahia",tcp_horizontal=20,tcp_vertical=12,udp_horizontal=20,udp_vertical=8,smtp_destinations=5,
    tcp_ports=[21,22,23,110,111,135,139,143,445,465,587,993,995,1433,1521,2323,3306,3389,5432,5900,6379,7547,8291,9200,11211,27017],
    udp_ports=[69,111,137,138,161,162,389,623,1434,1900,3702,5353,5355,5683,11211])
SETTINGS=dict(max_execution_time=35,max_threads=2,max_memory_usage=768*1024**2,use_skip_indexes_if_final=1,
    max_rows_to_group_by=150000,group_by_overflow_mode="throw",max_result_rows=100001,result_overflow_mode="throw",
    apply_prewhere_after_final=0,optimize_move_to_prewhere=0,do_not_merge_across_partitions_select_final=1,
    use_skip_indexes_if_final_exact_mode=1)
LABELS={"tcp_horizontal":"Possível varredura TCP horizontal","tcp_vertical":"Possível varredura TCP vertical",
    "udp_horizontal":"Possível varredura UDP horizontal","udp_vertical":"Possível varredura UDP vertical",
    "smtp25":"SMTP/25 para múltiplos destinos","c2":"Destino associado a lista C2/botnet"}

def policy(path=POLICY):
    cfg=dict(DEFAULT)
    if Path(path).exists():
        raw=json.loads(Path(path).read_text())
        if not isinstance(raw,dict) or set(raw)-set(cfg): raise ValueError("Política NAT inválida")
        cfg.update(raw)
    ZoneInfo(cfg["zone"])
    for k in ("tcp_horizontal","tcp_vertical","udp_horizontal","udp_vertical","smtp_destinations"):
        if type(cfg[k]) is not int or not 5<=cfg[k]<=200: raise ValueError("Limiar NAT inválido: "+k)
    for k in ("tcp_ports","udp_ports"):
        ports=cfg[k]
        if not isinstance(ports,list) or not 1<=len(ports)<=64 or any(type(n) is not int or not 1<=n<=65535 for n in ports): raise ValueError("Portas NAT inválidas")
        cfg[k]=sorted(set(ports))
        if set(cfg[k])&{53,80,123,443} or (k=="tcp_ports" and 25 in cfg[k]): raise ValueError("Porta comum/SMTP deve ficar fora da política de varredura")
    if cfg["tcp_vertical"]>len(cfg["tcp_ports"]) or cfg["udp_vertical"]>len(cfg["udp_ports"]): raise ValueError("Limiar vertical supera portas selecionadas")
    return cfg

def window(cfg,now=None):
    now=now or datetime.now(timezone.utc)
    t=(now-timedelta(minutes=6)).astimezone(ZoneInfo(cfg["zone"]))
    end=t.replace(minute=t.minute//10*10,second=0,microsecond=0)
    return end-timedelta(minutes=10),end

def names_for(start,end):
    names=[];dt=start
    while dt<end:
        names.append("nfcapd."+dt.strftime("%Y%m%d%H%M%S"));dt+=timedelta(seconds=30)
    if len(names)!=20 or len(set(names))!=20: raise ValueError("Rotação esperada de 30s")
    return names

def bound(values,prefix="p",typ="String"):
    args={prefix+str(i):v for i,v in enumerate(values)}
    return ",".join("{"+k+":"+typ+"}" for k in args),args

def manifests(c,names):
    slots,args=bound(names)
    rows=c.query("SELECT file_name,file_id,accepted,records FROM "+nat.FILES+" FINAL WHERE file_name IN ("+slots+")",args,settings={"max_execution_time":10,"max_threads":1})
    done={}
    for r in rows:
        if r["file_name"] not in names or r["file_name"] in done or not re.fullmatch("[0-9a-f]{64}",r["file_id"]): raise RuntimeError("Manifesto divergente")
        done[r["file_name"]]=r
    return done

def cohort(done):
    slots,args=bound([r["file_id"] for r in done.values()],"f")
    return "file_id IN ("+slots+")",args

def group_query(done,extra,params):
    where,args=cohort(done);args.update(params)
    sql=("SELECT exporter,export_sysid,private_ip,public_ip,remote_ip,remote_port,protocol,"
         "count() AS records,min(first_ms) AS observed_first_ms,max(last_ms) AS observed_last_ms,"
         "argMax(tuple(private_port,public_port,first_ms,last_ms),tuple(last_ms,file_id,row_no)) AS sample "
         "FROM "+nat.TABLE+" FINAL PREWHERE "+where+" WHERE ("+extra+") "
         "GROUP BY exporter,export_sysid,private_ip,public_ip,remote_ip,remote_port,protocol LIMIT "+str(LIMIT_GROUPS+1))
    return sql,args

def grouped(c,done,extra,params):
    sql,args=group_query(done,extra,params)
    rows=c.query(sql,args,settings=SETTINGS)
    if len(rows)>LIMIT_GROUPS: raise RuntimeError("Limite de grupos excedido; nenhum resultado parcial")
    # ClickHouse substitutes SELECT aliases inside other aggregate arguments.
    # Keep SQL aliases distinct from source columns, then restore our public row schema.
    for row in rows:
        row["first_ms"]=row.pop("observed_first_ms")
        row["last_ms"]=row.pop("observed_last_ms")
    return rows

def scan_filter(cfg):
    tcp,a=bound(cfg["tcp_ports"],"t","UInt16")
    udp,b=bound(cfg["udp_ports"],"u","UInt16")
    return "(protocol=6 AND (remote_port=25 OR remote_port IN ("+tcp+"))) OR (protocol=17 AND remote_port IN ("+udp+"))",{**a,**b}

def scan_rows(c,done,cfg):
    extra,params=scan_filter(cfg)
    return grouped(c,done,extra,params)

def finding(kind,key,rows,threshold=None,extra=None):
    ordered=sorted(rows,key=lambda r:(-int(r["records"]),r["remote_ip"],int(r["remote_port"]),r["public_ip"]))
    f=dict(kind=kind,exporter=key[0],export_sysid=key[1],private_ip=key[2],target=str(key[3]),
           destinations=len({r["remote_ip"] for r in rows}),ports=len({int(r["remote_port"]) for r in rows}),
           records=sum(int(r["records"]) for r in rows),first_ms=min(int(r["first_ms"]) for r in rows),
           last_ms=max(int(r["last_ms"]) for r in rows),public_ips=sorted({r["public_ip"] for r in rows})[:20],
           public_ips_limited=len({r["public_ip"] for r in rows})>20,threshold=threshold,evidence=ordered[:EVIDENCE],evidence_limited=len(rows)>EVIDENCE)
    if extra: f.update(extra)
    return f

def detect(rows,cfg):
    groups=defaultdict(list)
    for r in rows:
        p=int(r["protocol"]);port=int(r["remote_port"]);base=(r["exporter"],r["export_sysid"],r["private_ip"])
        if p==6 and port==25:
            groups[("smtp25",base+(25,))].append(r);continue
        label="tcp" if p==6 else "udp" if p==17 else None
        if label is None or port not in cfg[label+"_ports"]: continue
        groups[(label+"_horizontal",base+(port,))].append(r)
        groups[(label+"_vertical",base+(r["remote_ip"],))].append(r)
    out=[]
    for (kind,key),rs in groups.items():
        threshold=cfg["smtp_destinations" if kind=="smtp25" else kind]
        n=len({int(r["remote_port"]) for r in rs}) if kind.endswith("vertical") else len({r["remote_ip"] for r in rs})
        if n>=threshold: out.append(finding(kind,key,rs,threshold))
    return out

def fresh_index(now,cfg,folder=FEEDS):
    settings=ti.settings_from_env(read_env(Path("/etc/orbymon/threat.env")) if Path("/etc/orbymon/threat.env").exists() else {})
    from .bidir_config import read_config,load_profile
    net=read_config("/etc/orbymon/bidir.json");profile=load_profile(net)
    ours=list(profile["protected_cidrs"])+list(profile["cgnat_pools"])+list(profile.get("inside_private_cidrs",[]))+list(net.get("extra_infrastructure_cidrs",[]))
    idx=ti.Index(ours);states={}
    for feed in ti.FEEDS:
        if feed.category!="bot": continue
        path=Path(folder)/(feed.name+".txt")
        if feed.name in settings["disabled"]: states[feed.name]="disabled";continue
        try:
            st=path.stat()
            age=now.timestamp()-st.st_mtime
            if not 0<=age<=86400 or st.st_size>ti.MAX_DOWNLOAD:
                states[feed.name]="stale";continue
            n=idx.add(feed,ti.parse(feed,path.read_text(encoding="utf-8",errors="replace")))
            states[feed.name]="fresh" if n else "empty"
        except OSError: states[feed.name]="unavailable"
    return idx.build(),states

def threat_rows(c,done,idx):
    where,args=cohort(done)
    rows=c.query("SELECT DISTINCT remote_ip FROM "+nat.TABLE+" FINAL PREWHERE "+where+" LIMIT "+str(LIMIT_REMOTES+1),args,settings=SETTINGS)
    if len(rows)>LIMIT_REMOTES: raise RuntimeError("Limite de IPs remotos C2 excedido")
    matched={}
    for r in rows:
        infos={i for i in idx.lookup(r["remote_ip"]) if i[1]=="bot"}
        if infos: matched[r["remote_ip"]]=infos
    if len(matched)>LIMIT_MATCHES: raise RuntimeError("Limite de IPs listados C2 excedido")
    if not matched: return [],len(rows)
    slots,params=bound(sorted(matched),"r")
    rs=grouped(c,done,"remote_ip IN ("+slots+")",params)
    groups=defaultdict(list);labels={}
    for r in rs:
        infos={i for i in matched[r["remote_ip"]] if not i[2] or i[2]==int(r["remote_port"])}
        if not infos: continue
        key=(r["exporter"],r["export_sysid"],r["private_ip"],r["remote_ip"]+":"+str(r["remote_port"])+"/"+str(r["protocol"]))
        groups[key].append(r);labels[key]=infos
    out=[]
    for key,rs in groups.items():
        _,sources,port,malware=ti.classify(labels[key])
        out.append(finding("c2",key,rs,extra=dict(sources=sources,listed_port=port,malware=malware)))
    return out,len(rows)

def analyze_legacy(c,cfg,now=None):
    now=now or datetime.now(timezone.utc)
    start,end=window(cfg,now)
    names=names_for(start,end);done=manifests(c,names)
    out=dict(start=start.isoformat(),end=end.isoformat(),checked_at=now.isoformat(),expected=20,completed=len(done),
             missing=[n for n in names if n not in done],state="incomplete",c2_state="not_run",findings=[],policy=cfg)
    if len(done)!=20: return out
    out["accepted"]=sum(int(r["accepted"]) for r in done.values())
    rows=scan_rows(c,done,cfg)
    findings=detect(rows,cfg);out["groups"]=len(rows)
    if len(findings)>LIMIT_FINDINGS: raise RuntimeError("Limite de ocorrências excedido")
    # C2 is independent: unavailable feeds/query must not discard valid TCP/UDP/SMTP.
    try:
        idx,states=fresh_index(now,cfg)
        out["feeds"]=states
        if idx.size():
            hits,remotes=threat_rows(c,done,idx)
            if len(findings)+len(hits)>LIMIT_FINDINGS: raise RuntimeError("Limite C2 excedido")
            findings.extend(hits);out["remote_count"]=remotes
            out["c2_state"]="complete" if all(v in ("fresh","disabled") for v in states.values()) else "partial_feeds"
        else: out["c2_state"]="unavailable"
    except Exception as exc:
        out["c2_state"]="unavailable";out["c2_error"]=type(exc).__name__
    out.update(state="complete",findings=sorted(findings,key=lambda f:(f["kind"],-f["records"],f["private_ip"],f["target"])))
    return out

def analyze(c,cfg,now=None,incremental=None):
    from . import mikrotik_incremental as inc
    if incremental is None: incremental=inc.ENABLE.is_file()
    if not incremental: return analyze_legacy(c,cfg,now)
    now=now or datetime.now(timezone.utc)
    start,end=window(cfg,now)
    names=names_for(start,end);done=manifests(c,names)
    out=dict(start=start.isoformat(),end=end.isoformat(),checked_at=now.isoformat(),expected=20,completed=len(done),
             missing=[n for n in names if n not in done],state="incomplete",c2_state="not_run",findings=[],policy=cfg,
             engine="incremental_v1")
    if len(done)!=20: return out
    out["accepted"]=sum(int(r["accepted"]) for r in done.values())
    summary=inc.read_files(c,done,cfg)
    out.update(summary_missing=summary["missing"],summary_invalid=summary["invalid"],feeds=summary["feeds"],
               subscriber_state=summary["subscriber_state"],subscriber_groups=summary["subscriber_groups"],
               subscriber_records=summary["subscriber_records"])
    if summary["missing"] or summary["invalid"]: return out
    findings=detect(summary["scan"],cfg);out["groups"]=len(summary["scan"])
    if len(findings)>LIMIT_FINDINGS: raise RuntimeError("Limite de ocorrências excedido")
    states=summary["c2_states"]
    hits=inc.c2_findings(summary["threats"])
    if summary["c2_overflow"] or len(findings)+len(hits)>LIMIT_FINDINGS:
        out["c2_state"]="unavailable"
        out["c2_error"]="limit"
    else:
        findings.extend(hits)
        out["c2_state"]="complete" if states==["complete"] else "partial_feeds" if any(x in states for x in ("complete","partial_feeds")) else "unavailable"
    out.update(state="complete",findings=sorted(findings,key=lambda f:(f["kind"],-f["records"],f["private_ip"],f["target"])))
    return out

def save(out,folder=ROOT):
    name=datetime.fromisoformat(out["end"]).astimezone(timezone.utc).strftime("%Y%m%dT%H%MZ")+".json"
    fd,tmp=tempfile.mkstemp(prefix=".nat-security-",dir=folder)
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),0o640);json.dump(out,f,ensure_ascii=False);f.flush();os.fsync(f.fileno())
        os.replace(tmp,Path(folder)/name)
    finally: Path(tmp).unlink(missing_ok=True)
    for p in Path(folder).glob("20??????T????Z.json"):
        if p.is_file() and time.time()-p.stat().st_mtime>30*86400: p.unlink()

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    mode=ap.add_mutually_exclusive_group()
    mode.add_argument("--commit",action="store_true");mode.add_argument("--dry-run",action="store_true");mode.add_argument("--explain",action="store_true",help="Plano de leitura, sem executar a agregação")
    ap.add_argument("--legacy",action="store_true",help="Diagnóstico explícito pela tabela detalhada; sem gravação")
    a=ap.parse_args()
    if a.legacy and a.commit: ap.error("Legacy somente diagnóstico")
    cfg=policy()
    c=setup.client(setup.account_env("reader"))
    started=time.monotonic()
    # Lock also prevents overlapping manual runs.
    with Path("/run/lock/orbyflow-nat-security.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.explain:
            names=names_for(*window(cfg));done=manifests(c,names)
            if len(done)!=20: raise RuntimeError("Janela incompleta: %d/20 arquivos"%len(done))
            print("Plano legado da tabela detalhada (diagnóstico, não usado pelo incremental):")
            sql,args=group_query(done,*scan_filter(cfg))
            rows=c.query("EXPLAIN indexes=1 "+sql,args,settings=SETTINGS)
            for row in rows: print(row.get("explain",""))
            return
        out=analyze(c,cfg,incremental=False if a.legacy else None)
        if a.commit: save(out)
    counts={k:sum(f["kind"]==k for f in out["findings"]) for k in LABELS}
    print(json.dumps({**{k:v for k,v in out.items() if k not in ("findings","policy")},"counts":counts,"seconds":round(time.monotonic()-started,2),"dry_run":not a.commit},ensure_ascii=False))
if __name__=="__main__": main()
