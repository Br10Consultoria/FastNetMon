"""Experimental hourly passive analysis, separate from 10-minute findings.
Bounded raw query: only selected service ports, 6 closed slices, one observation face.
Never extrapolates distinct endpoints, never claims coordination or attack.
"""
import argparse,json,time
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from . import scan_watch as sw,scan_policy as sp,udp_policy as up,behavior_history as bh
MAX_ROWS=150000
MAX_EVIDENCE=30
MAX_SIGNALS=2000
TCP_MIN=12
UDP_MIN=20
DISTRIBUTED_MIN=12
MIN_SLICES=3
# Resgate de leitura somente quando a query horaria expira no MariaDB.
# O service tem TimeoutStartSec=150: 25s de consulta original + ate ~105s
# de consulta segmentada, sem alterar a configuracao global do banco.
TIMEOUT_CODE=1969
CHUNK_MINUTES=10
RESCUE_BUDGET_SECONDS=80

def end_hour(now=None):
    now=(now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)-timedelta(minutes=8)
    return now.replace(minute=0,second=0,microsecond=0)

def query(cfg,nets,begin,end,direction,proto,ports):
    sql,args=sw.query(cfg,nets,begin,end,direction,automatic=False,port=1)
    sql=sql.replace("max_statement_time=20","max_statement_time=25")
    sql=sql.replace("protocol IN ('tcp','6')","protocol IN ('udp','17')" if proto=="udp" else "protocol IN ('tcp','6')")
    sql=sql.replace("dst_port=%s","dst_port IN ("+",".join(["%s"]*len(ports))+")")
    # DATETIME stored UTC, group by actual ten-minute slice; no session timezone.
    slice_sql="TIMESTAMPDIFF(MINUTE,'1970-01-01 00:00:00',bucket_utc) DIV 10"
    sql=sql.replace("SUM(flow_records),MIN(bucket_utc),MAX(bucket_utc)","SUM(flow_records),MIN(bucket_utc),MAX(bucket_utc),"+slice_sql)
    sql=sql.replace("GROUP BY src_ip,dst_ip,dst_port,input_if,output_if LIMIT","GROUP BY src_ip,dst_ip,dst_port,input_if,output_if,"+slice_sql+" LIMIT")
    return sql,tuple(args[:-2])+tuple(ports)+(MAX_ROWS+1,)

def _statement_timed_out(exc):
    """MariaDB 1969 = max_statement_time excedido; outros erros nao sao retry."""
    return (bool(getattr(exc, "args", ()))
            and exc.args[0] == TIMEOUT_CODE)


def read_rows(cur,cfg,nets,begin,end,direction,proto,ports):
    """Query original 1h; em 1969, reexecutar 6 subconsultas 10min.

    O GROUP BY da query inclui a fatia exata de 10min. Assim, consultas
    em limites de fatia produzem os mesmos grupos da query de 1 hora.
    Nenhum subconjunto eh gravado se qualquer parte falhar ou exceder limite.
    """
    sql,args=query(cfg,nets,begin,end,direction,proto,ports)
    try:
        cur.execute(sql,args)
        raw=cur.fetchall()
    except Exception as exc:
        if not _statement_timed_out(exc):
            raise
        if (end-begin!=timedelta(hours=1) or
                begin.minute!=0 or begin.second or begin.microsecond or
                end.minute!=0 or end.second or end.microsecond):
            raise
        print("Comportamento: consulta 1h excedeu max_statement_time "
              "(proto=%s sentido=%s fim=%s UTC); reexecutando 6 fatias "
              "de 10min, sem dados parciais." % (proto,direction,end),flush=True)
        started=time.monotonic()
        raw=[]
        at=begin
        while at<end:
            if time.monotonic()-started>RESCUE_BUDGET_SECONDS:
                raise RuntimeError(
                    "Limite de tempo da recuperação da hora %s UTC excedido; "
                    "nenhum snapshot parcial." % end)
            next_at=min(end,at+timedelta(minutes=CHUNK_MINUTES))
            sub_sql,sub_args=query(cfg,nets,at,next_at,direction,proto,ports)
            cur.execute(sub_sql,sub_args)
            part=cur.fetchall()
            if len(part)>MAX_ROWS or len(raw)+len(part)>MAX_ROWS:
                raise RuntimeError(
                    "Limite total de %d pares/fatias excedido na recuperação; "
                    "nenhum snapshot parcial." % MAX_ROWS)
            raw.extend(part)
            at=next_at
        print("Comportamento: consulta 1h recomposta de 6 fatias, "
              "pares/fatias=%d (proto=%s sentido=%s)." %
              (len(raw),proto,direction),flush=True)
    if len(raw)>MAX_ROWS:
        raise RuntimeError(
            "Limite de grupos excedido; nenhuma janela parcial sera registrada")
    return raw


def analyze(rows,proto,direction,horizontal_min=None):
    horizontal_min=horizontal_min or (5 if proto=='tcp' else 12)
    slow=defaultdict(list);distributed=defaultdict(list)
    for r in rows:
        if not r.get("network") or int(r["records"])<=0: continue
        # Never aggregate independent customers into a single alleged source.
        slow[(r["network"],r["src_ip"],str(r["dst_port"]))].append(r)
        distributed[(r["network"],r["dst_ip"],str(r["dst_port"]))].append(r)
    out=[]
    for kind,groups in (("persistent",slow),("distributed",distributed)):
        for (network,ip,port),group in groups.items():
            peers={r["dst_ip"] if kind=="persistent" else r["src_ip"] for r in group}
            slices={r["slice"] for r in group}
            minimum=(TCP_MIN if proto=="tcp" else UDP_MIN) if kind=="persistent" else DISTRIBUTED_MIN
            if len(peers)<minimum or len(slices)<MIN_SLICES: continue
            per_slice=defaultdict(set)
            for r in group:
                per_slice[r["slice"]].add(r["dst_ip"] if kind=="persistent" else r["src_ip"])
            peak=max(map(len,per_slice.values()))
            low_volume=kind=="persistent" and peak<horizontal_min
            # Distributed means shared destination/port, not proof of coordinated behavior.
            # Repeated same peer across slices counts once.
            ordered=sorted(group,key=lambda r:(-int(r["records"]),r["src_ip"],r["dst_ip"],r["slice"],r["input_if"],r["output_if"]))
            out.append(dict(protocol=proto,direction=direction,kind=kind,network=network,ip=ip,port=int(port),peers=len(peers),slices=len(slices),records=sum(int(r["records"]) for r in group),minimum=minimum,peak_slice_peers=peak,horizontal_min=horizontal_min,low_volume=low_volume,evidence=[sw.evidence(r) for r in ordered[:MAX_EVIDENCE]],truncated=len(ordered)>MAX_EVIDENCE))
    if len(out)>MAX_SIGNALS: raise RuntimeError("Limite de candidatos excedido; janela não registrada parcialmente")
    return sorted(out,key=lambda x:(x["network"],x["kind"],x["ip"],x["port"]))

def run(db,cfg,profile,end=None,dry_run=False,tcp_policy=None,udp_policy=None):
    end=end or end_hour();begin=end-timedelta(hours=1)
    nets=sw.networks(cfg,profile)
    tcp_policy=tcp_policy or sp.load();udp_policy=udp_policy or up.load()
    # SMTP is audited separately; DNS/QUIC/NTP are not automatic UDP candidates.
    ports={"tcp":tuple(sorted((set(sw.RISK_PORTS)|set(tcp_policy["extra_ports"]))-{25})), "udp":tuple(udp_policy["ports"])}
    counts={};signals=[];snapshot=[];snapshot_count=0
    try:
        with db.cursor() as cur:
            import os
            certified = None

            if os.getenv("ORBYMON_BEHAVIOR_BACKEND") == "certified":
                from .behavior_certificate import certified_window
                certified = certified_window(
                    cur,cfg,nets,begin,end,
                    ports,tcp_policy,udp_policy
                )

            for proto in ("tcp","udp"):
                for direction in ("in","out"):
                    if certified is not None:
                        raw = [
                            tuple(r[k] for k in sw.FIELDS+("slice",))
                            for r in certified[proto+":"+direction]
                        ]
                    else:
                        raw=read_rows(cur,cfg,nets,begin,end,direction,proto,ports[proto])
                    counts[proto+":"+direction]=len(raw)
                    rows=list(sw.annotate((dict(zip(sw.FIELDS+("slice",),r)) for r in raw),nets,direction))
                    if not dry_run:
                        part=bh.compact(rows,proto,direction)
                        snapshot_count+=len(part)
                        if snapshot_count<=bh.MAX_ROWS: snapshot.extend(part)
                        else: snapshot.clear()
                    signals.extend(analyze(rows,proto,direction,(tcp_policy if proto=="tcp" else udp_policy)["horizontal_min"]))
                    if len(signals)>MAX_SIGNALS: raise RuntimeError("Limite total de candidatos excedido; janela não registrada parcialmente")
            if not dry_run:
                bh.write_snapshot(cur,end,snapshot,bh.fingerprint(cfg,nets,ports,tcp_policy["horizontal_min"],udp_policy["horizontal_min"]),tcp_policy["horizontal_min"],udp_policy["horizontal_min"],row_count=snapshot_count)
                cur.execute("DELETE FROM orby_behavior_findings WHERE bucket_end=%s",(end,))
                for f in signals:
                    cur.execute("INSERT INTO orby_behavior_findings(bucket_end,protocol,direction,kind,network,ip,port,peers,slices,records,detail) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(end,f["protocol"],f["direction"],f["kind"],f["network"],f["ip"],f["port"],f["peers"],f["slices"],f["records"],json.dumps(f,ensure_ascii=False)))
                cur.execute("INSERT INTO orby_behavior_windows(bucket_end,observed,signals,checked_at) VALUES (%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE observed=VALUES(observed),signals=VALUES(signals),checked_at=VALUES(checked_at)",(end,sum(counts.values()),len(signals)))
                for table in ("orby_behavior_findings","orby_behavior_windows"):
                    cur.execute("DELETE FROM "+table+" WHERE bucket_end<%s",(end-timedelta(days=30),))
        if not dry_run: db.commit()
    except Exception:
        db.rollback();raise
    print("Comportamento UTC",begin,end,"grupos",counts,"candidatos",len(signals),"dry_run",dry_run)
    return signals

def main():
    from .bidir_config import read_config,load_profile
    from .mysql_sink import connection_from_env
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--config",default="/etc/orbymon/bidir.json");p.add_argument("--dry-run",action="store_true")
    a=p.parse_args();cfg=read_config(a.config);db=connection_from_env()
    try: run(db,cfg,load_profile(cfg),dry_run=a.dry_run)
    finally: db.close()
if __name__=="__main__": main()
