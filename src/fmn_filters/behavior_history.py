"""Bounded exact-peer intermediate snapshots; no raw-flow access."""
import hashlib,json
from collections import defaultdict
from datetime import timedelta
CHUNK=500
MAX_ROWS=200000
MAX_SIGNALS=2000
HORIZONS={6:(24,40,24,3,6),24:(48,80,48,6,12)}

def fingerprint(cfg,nets,ports,tcp_min,udp_min):
    obj=[sorted((str(n),label) for n,label in nets),{d:sorted(cfg["observation_ifindexes"][d]) for d in ("in","out")},ports,tcp_min,udp_min]
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def compact(rows,proto,direction):
    groups=defaultdict(int)
    for r in rows:
        if r.get("network") and int(r["records"])>0:
            groups[(proto,direction,r["network"],r["src_ip"],r["dst_ip"],int(r["dst_port"]),int(r["slice"]))]+=int(r["records"])
    return [list(k)+[v] for k,v in sorted(groups.items())]

def write_snapshot(cur,end,rows,signature,tcp_min,udp_min,row_count=None):
    row_count=len(rows) if row_count is None else row_count
    if row_count>MAX_ROWS: rows=[]  # preserve hourly findings, mark oversized input without storing partial pairs
    elif row_count!=len(rows): raise RuntimeError("Snapshot incompleto")
    # Metadata and chunks are in the same transaction as the hourly findings.
    cur.execute("DELETE FROM orby_behavior_chunks WHERE bucket_end=%s",(end,))
    for i in range(0,len(rows),CHUNK):
        cur.execute("INSERT INTO orby_behavior_chunks(bucket_end,chunk_no,payload) VALUES (%s,%s,%s)",(end,i//CHUNK,json.dumps(rows[i:i+CHUNK],ensure_ascii=False,separators=(",",":"))))
    cur.execute("INSERT INTO orby_behavior_snapshots(bucket_end,policy_hash,tcp_min,udp_min,row_count,chunk_count) VALUES (%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE policy_hash=VALUES(policy_hash),tcp_min=VALUES(tcp_min),udp_min=VALUES(udp_min),row_count=VALUES(row_count),chunk_count=VALUES(chunk_count)",(end,signature,tcp_min,udp_min,row_count,(len(rows)+CHUNK-1)//CHUNK))
    for table in ("orby_behavior_chunks","orby_behavior_snapshots"):
        cur.execute("DELETE FROM "+table+" WHERE bucket_end<%s",(end-timedelta(hours=72),))

def load(cur,end,hours):
    start=end-timedelta(hours=hours)
    cur.execute("SELECT bucket_end,policy_hash,tcp_min,udp_min,row_count,chunk_count FROM orby_behavior_snapshots WHERE bucket_end>%s AND bucket_end<=%s ORDER BY bucket_end",(start,end))
    meta=cur.fetchall()
    expected={end-timedelta(hours=i) for i in range(hours)}
    seen={r[0] for r in meta}
    if seen!=expected:
        # Distinguish startup from a missing hour after snapshots started.
        cur.execute("SELECT MIN(bucket_end) FROM orby_behavior_snapshots")
        first=cur.fetchone()[0]
        state="warming" if first is None or (first>start+timedelta(hours=1) and seen=={t for t in expected if t>=first}) else "gap"
        return state,len(seen),[],None,"Cobertura incompleta: %d/%d horas"%(len(seen),hours)
    if len({(r[1],r[2],r[3]) for r in meta})!=1:
        return "policy",hours,[],None,"Configuração mudou no período; aguarde uma janela homogênea."
    total=sum(int(r[4]) for r in meta)
    if total>MAX_ROWS:
        return "limit",hours,[],None,"Limite de %d pares/fatias; sem resultado parcial."%MAX_ROWS
    cur.execute("SET STATEMENT max_statement_time=15 FOR SELECT bucket_end,chunk_no,payload FROM orby_behavior_chunks WHERE bucket_end>%s AND bucket_end<=%s ORDER BY bucket_end,chunk_no LIMIT %s",(start,end,(MAX_ROWS//CHUNK)+hours+1))
    rows=[];counts=defaultdict(int);chunks=defaultdict(int)
    for at,idx,payload in cur.fetchall():
        if at not in seen or idx!=chunks[at]: raise RuntimeError("Sequência de agregados inválida")
        part=json.loads(payload)
        if not isinstance(part,list) or len(part)>CHUNK: raise RuntimeError("Agregado inválido")
        chunks[at]+=1;counts[at]+=len(part)
        if len(rows)+len(part)>MAX_ROWS: raise RuntimeError("Limite de leitura excedido")
        rows.extend(part)
    for at,_,_,_,n,c in meta:
        if counts[at]!=n or chunks[at]!=c: raise RuntimeError("Agregado incompleto")
    return "complete",hours,rows,(meta[0][2],meta[0][3]),""

def analyze(rows,hours,thresholds):
    tcp,udp,dist,min_hours,min_slices=HORIZONS[hours]
    groups=defaultdict(list)
    for proto,direction,network,src,dst,port,slice_id,records in rows:
        groups[(proto,direction,network,"persistent",src,port)].append((dst,slice_id,records))
        groups[(proto,direction,network,"distributed",dst,port)].append((src,slice_id,records))
    result=[]
    for (proto,direction,network,kind,ip,port),entries in groups.items():
        peers={r[0] for r in entries};slices={r[1] for r in entries}
        active_hours=len({s//6 for s in slices})
        minimum=(tcp if proto=="tcp" else udp) if kind=="persistent" else dist
        if len(peers)<minimum or len(slices)<min_slices or active_hours<min_hours: continue
        per_slice=defaultdict(set);peer_records=defaultdict(int)
        for peer,s,records in entries:
            per_slice[s].add(peer);peer_records[peer]+=records
        peak=max(map(len,per_slice.values()))
        hourly_peers=defaultdict(set);hourly_slices=defaultdict(set)
        for peer,s,_ in entries:
            hourly_peers[s//6].add(peer);hourly_slices[s//6].add(s)
        hourly_min=(12 if proto=="tcp" else 20) if kind=="persistent" else 12
        hourly_qualified=sum(len(p)>=hourly_min and len(hourly_slices[hour])>=3 for hour,p in hourly_peers.items())
        horizontal=thresholds[0] if proto=="tcp" else thresholds[1]
        result.append(dict(protocol=proto,direction=direction,network=network,kind=kind,ip=ip,port=port,peers=len(peers),slices=len(slices),active_hours=active_hours,hourly_qualified=hourly_qualified,records=sum(peer_records.values()),peak_slice_peers=peak,horizontal_min=horizontal,low_volume=kind=="persistent" and peak<horizontal,horizon=hours,evidence=[dict(peer=p,records=r) for p,r in sorted(peer_records.items(),key=lambda x:(-x[1],x[0]))[:30]],truncated=len(peers)>30))
        if len(result)>MAX_SIGNALS: raise OverflowError("Limite de candidatos excedido")
    return sorted(result,key=lambda f:(f["protocol"],f["direction"],f["network"],f["kind"],f["ip"],f["port"]))
