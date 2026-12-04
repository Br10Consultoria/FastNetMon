"""Bounded per-file analytics in the NAT decode pass. No router or ERP actions."""
from collections import defaultdict
from datetime import datetime,timezone
from functools import lru_cache
from pathlib import Path
import hashlib,json
from . import mikrotik_security as sec,threat_intel as ti

TABLE="mikrotik_security_files_v1"
ENABLE=Path("/etc/orbymon/nat-incremental.enabled")
MAX_GROUPS=20000
MAX_SUBSCRIBERS=20000
MAX_PAYLOAD=8*1024**2
MAX_WINDOW_GROUPS=100000
COLS=("file_id","file_name","policy_hash","payload","created_at")
def schema(db):
    if db!="orbyflow_nat": raise ValueError("Banco NAT isolado obrigatório")
    return """CREATE TABLE IF NOT EXISTS orbyflow_nat.mikrotik_security_files_v1 (
file_id String,file_name String,policy_hash String,payload String,created_at DateTime('UTC')
) ENGINE=ReplacingMergeTree(created_at) ORDER BY file_id
TTL created_at + INTERVAL 2 DAY DELETE SETTINGS index_granularity=128"""

def fingerprint(cfg):
    return hashlib.sha256(json.dumps(cfg,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def key(row):
    return (row[11],row[12],row[0],row[2],row[4],row[5],row[8])

def group(row,idx):
    return dict(exporter=row[11],export_sysid=row[12],private_ip=row[0],public_ip=row[2],
                remote_ip=row[4],remote_port=row[5],protocol=row[8],records=1,
                first_ms=row[9],last_ms=row[10],sample=[row[1],row[3],row[9],row[10]],sample_row=idx)

def add_row(groups,row,idx):
    k=key(row)
    if k not in groups:
        if len(groups)>=MAX_GROUPS: raise OverflowError("Limite de grupos por arquivo")
        groups[k]=group(row,idx)
        return
    r=groups[k];r["records"]+=1
    r["first_ms"]=min(r["first_ms"],row[9])
    r["last_ms"]=max(r["last_ms"],row[10])
    if (row[10],idx)>(r["sample"][3],r["sample_row"]):
        r["sample"]=[row[1],row[3],row[9],row[10]];r["sample_row"]=idx

class Accumulator:
    def __init__(self,cfg=None,now=None,index_factory=None):
        self.cfg=cfg or sec.policy()
        self.tcp=set(self.cfg["tcp_ports"])|{25};self.udp=set(self.cfg["udp_ports"])
        self.groups={};self.threats={};self.subscribers={}
        self.scan_state="complete";self.sub_state="complete";self.accepted=0
        self.feeds={};self.c2_state="unavailable";self.lookup=None
        try:
            idx,self.feeds=(index_factory or sec.fresh_index)(now or datetime.now(timezone.utc),self.cfg)
            if idx.size():
                self.lookup=lru_cache(maxsize=32768)(idx.lookup)
                self.c2_state="complete" if all(v in ("fresh","disabled") for v in self.feeds.values()) else "partial_feeds"
        except Exception:
            self.c2_state="unavailable"

    def add(self,row,idx):
        self.accepted+=1
        proto,port=row[8],row[5]
        if self.scan_state=="complete" and ((proto==6 and port in self.tcp) or (proto==17 and port in self.udp)):
            try: add_row(self.groups,row,idx)
            except OverflowError: self.groups.clear();self.scan_state="limit"
        if self.sub_state=="complete":
            k=(row[11],row[12],row[0],proto)
            if k not in self.subscribers:
                if len(self.subscribers)>=MAX_SUBSCRIBERS:
                    self.subscribers.clear();self.sub_state="limit"
                else: self.subscribers[k]=[0,0,0]
            if self.sub_state=="complete":
                v=self.subscribers[k];v[0]+=1;v[1]+=row[15];v[2]+=row[16]
        if self.lookup is not None:
            try:
                infos={i for i in self.lookup(row[4]) if i[1]=="bot" and (not i[2] or i[2]==port)}
                if infos:
                    add_row(self.threats,row,idx)
                    r=self.threats[key(row)]
                    r["indicators"]=sorted(infos)
            except Exception:
                self.lookup=None;self.threats.clear();self.c2_state="unavailable"

    def payload(self):
        obj=dict(version=1,accepted=self.accepted,scan_state=self.scan_state,c2_state=self.c2_state,feeds=self.feeds,
                 subscriber_state=self.sub_state,groups=list(self.groups.values()),threats=list(self.threats.values()),
                 subscribers=[[*k,*v] for k,v in self.subscribers.items()])
        raw=json.dumps(obj,separators=(",",":"),ensure_ascii=False)
        if len(raw.encode())>MAX_PAYLOAD: raise OverflowError("Resumo acima do limite")
        return raw

    def publish(self,client,fid,name):
        client.insert(TABLE,COLS,[(fid,name,fingerprint(self.cfg),self.payload(),datetime.now(timezone.utc))])

def merge(groups,row):
    k=tuple(row[x] for x in ("exporter","export_sysid","private_ip","public_ip","remote_ip","remote_port","protocol"))
    if k not in groups:
        if len(groups)>=MAX_WINDOW_GROUPS: raise OverflowError("Limite de grupos na janela")
        groups[k]=dict(row)
        return
    r=groups[k];r["records"]+=row["records"]
    r["first_ms"]=min(r["first_ms"],row["first_ms"]);r["last_ms"]=max(r["last_ms"],row["last_ms"])
    if (row["sample"][3],row["sample_row"])>(r["sample"][3],r["sample_row"]):
        r["sample"]=row["sample"];r["sample_row"]=row["sample_row"]
    if "indicators" in row:
        r["indicators"]=[list(i) for i in sorted({tuple(i) for i in r.get("indicators",[])+row["indicators"]})]

def read_files(client,done,cfg):
    """One bounded payload at a time; no raw-table scan and no unchecked partial window."""
    scan={};threats={};subs={};missing=[];invalid=[];feed_states=defaultdict(set);c2_states=set();sub_ok=True;c2_overflow=False
    # Fetch small batches to limit HTTP/JSON memory even if files are unusually large.
    for name,m in sorted(done.items()):
        rows=client.query("SELECT policy_hash,payload FROM "+TABLE+" FINAL WHERE file_id={f:String} AND file_name={n:String} LIMIT 2",
                          {"f":m["file_id"],"n":name},settings={"max_execution_time":10,"max_threads":1,"max_memory_usage":256*1024**2})
        if not rows: missing.append(name);continue
        if len(rows)!=1 or rows[0]["policy_hash"]!=fingerprint(cfg): invalid.append(name);continue
        raw=rows[0]["payload"]
        if len(raw.encode())>MAX_PAYLOAD: invalid.append(name);continue
        data=json.loads(raw)
        if data.get("version")!=1 or data.get("accepted")!=int(m["accepted"]): invalid.append(name);continue
        if data["scan_state"]!="complete": invalid.append(name)
        else:
            for row in data["groups"]: merge(scan,row)
        c2_states.add(data["c2_state"])
        for k,v in data["feeds"].items(): feed_states[k].add(v)
        if not c2_overflow:
            try:
                for row in data["threats"]: merge(threats,row)
            except OverflowError:
                threats.clear();c2_overflow=True
        if data["subscriber_state"]!="complete" or sum(r[4] for r in data["subscribers"])!=int(m["accepted"]): sub_ok=False
        else:
            for exporter,sysid,ip,proto,n,pk,by in data["subscribers"]:
                k=(exporter,sysid,ip,proto)
                if k not in subs:
                    if len(subs)>=MAX_WINDOW_GROUPS: sub_ok=False;continue
                    subs[k]=[0,0,0]
                a=subs[k];a[0]+=n;a[1]+=pk;a[2]+=by
    return dict(scan=list(scan.values()),threats=list(threats.values()),missing=missing,invalid=invalid,
                feeds={k:sorted(v) for k,v in feed_states.items()},c2_states=sorted(c2_states),c2_overflow=c2_overflow,
                subscriber_state="complete" if sub_ok and not missing and not invalid else "incomplete",
                subscriber_groups=len(subs),subscriber_records=sum(x[0] for x in subs.values()))

def c2_findings(rows):
    groups=defaultdict(list)
    for r in rows:
        k=(r["exporter"],r["export_sysid"],r["private_ip"],r["remote_ip"]+":"+str(r["remote_port"])+"/"+str(r["protocol"]))
        groups[k].append(r)
    out=[]
    for k,rs in groups.items():
        infos={tuple(i) for r in rs for i in r["indicators"]}
        _,sources,port,malware=ti.classify(sorted(infos))
        out.append(sec.finding("c2",k,rs,extra=dict(sources=sources,listed_port=port,malware=malware)))
    return out
