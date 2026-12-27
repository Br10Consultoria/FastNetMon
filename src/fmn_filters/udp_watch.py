"""Passive Huawei F2 UDP service-pattern detector. Never confirms an attack.
Independent of TCP and mitigation; one face per direction, closed ten-minute windows.
"""
from collections import defaultdict
from datetime import timedelta,datetime,timezone
from . import scan_watch as sw, udp_policy as up
import argparse,json

# Common high-volume DNS, NTP, QUIC, VPN and media ports deliberately not used
# as automatic scan candidates. They remain available in manual investigation.
PORTS=up.PORTS
HORIZONTAL_MIN=12
VERTICAL_MIN=6
MAX_ROWS=50000

def query(cfg,nets,begin,end,direction,policy=None):
    ports=tuple((policy or up.DEFAULT)["ports"])
    sql,args=sw.query(cfg,nets,begin,end,direction,automatic=False,port=1)
    # Reuse the exact same observation face, prefix constraints and bound parameters.
    sql=sql.replace("protocol IN ('tcp','6')","protocol IN ('udp','17')")
    sql=sql.replace("dst_port=%s","dst_port IN ("+",".join(["%s"]*len(ports))+")")
    return sql,tuple(args[:-2])+ports+(MAX_ROWS+1,)

def findings(rows,direction,policy=None):
    policy=policy or up.DEFAULT
    ports=set(policy["ports"])
    horizontal,vertical=defaultdict(list),defaultdict(list)
    for r in rows:
        if r["dst_port"] not in ports or r["records"]<=0 or not r.get("network"): continue
        horizontal[(r["src_ip"],str(r["dst_port"]))].append(r)
        vertical[(r["src_ip"],r["dst_ip"])].append(r)
    out=[]
    for kind,groups,threshold in (("horizontal",horizontal,policy["horizontal_min"]),("vertical",vertical,policy["vertical_min"])):
        for (src,key),group in groups.items():
            nd=len({r["dst_ip"] for r in group});np=len({r["dst_port"] for r in group})
            if (nd if kind=="horizontal" else np)<threshold: continue
            ordered=sorted(group,key=lambda r:(-r["records"],r["dst_ip"],r["dst_port"],r["input_if"],r["output_if"]))
            out.append(dict(protocol="udp",kind=kind,direction=direction,src_ip=src,target_key=key,
                            destinations=nd,ports=np,records=sum(int(r["records"]) for r in group),
                            networks=sorted({r["network"] for r in group}),evidence=[sw.evidence(r) for r in ordered[:sw.MAX_EVIDENCE]],
                            truncated=len(ordered)>sw.MAX_EVIDENCE,threshold=threshold,udp_criteria=policy))
    return sorted(out,key=lambda r:(r["kind"],r["src_ip"],r["target_key"]))

def closed_end(now=None):
    return sw.closed_end((now or datetime.now(timezone.utc))-timedelta(minutes=3))

def run(db,cfg,profile,end=None,dry_run=False,policy=None):
    policy=policy or up.load()
    end=end or closed_end();begin=end-timedelta(minutes=sw.WINDOW)
    nets=sw.networks(cfg,profile)
    counts={};signals=[]
    try:
        with db.cursor() as cur:
            import os
            certified = None

            if os.getenv("ORBYMON_UDP_BACKEND") == "certified":
                from .udp_certificate import certified_window
                certified = certified_window(
                    cur, cfg, nets, begin, end, policy
                )

            for direction in ("in","out"):
                if certified is not None:
                    raw = [
                        tuple(r[k] for k in sw.FIELDS)
                        for r in certified[direction]
                    ]
                else:
                    sql,args=query(cfg,nets,begin,end,direction,policy)
                    cur.execute(sql,args)
                    raw=cur.fetchall()
                if len(raw)>MAX_ROWS: raise RuntimeError("Limite UDP excedido; janela não analisada parcialmente")
                counts[direction]=len(raw)
                signals.extend(findings(sw.annotate((dict(zip(sw.FIELDS,r)) for r in raw),nets,direction),direction,policy))
            if not dry_run:
                cur.execute("DELETE FROM orby_udp_findings WHERE bucket_end=%s",(end,))
                for f in signals:
                    cur.execute("INSERT INTO orby_udp_findings(bucket_end,direction,kind,src_ip,target_key,destinations,ports,records,detail) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                                (end,f["direction"],f["kind"],f["src_ip"],f["target_key"],f["destinations"],f["ports"],f["records"],json.dumps(f,ensure_ascii=False)))
                cur.execute("INSERT INTO orby_udp_windows(bucket_end,observed_in,observed_out,signals,checked_at) VALUES (%s,%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE observed_in=VALUES(observed_in),observed_out=VALUES(observed_out),signals=VALUES(signals),checked_at=VALUES(checked_at)",(end,counts["in"],counts["out"],len(signals)))
                for table in ("orby_udp_findings","orby_udp_windows"):
                    cur.execute("DELETE FROM "+table+" WHERE bucket_end<%s",(end-timedelta(days=30),))
        if not dry_run: db.commit()
    except Exception:
        db.rollback()
        raise
    print("UDP UTC %s a %s: entrada=%d saída=%d grupos elegíveis; candidatos=%d; dry_run=%s"%(begin,end,counts["in"],counts["out"],len(signals),dry_run))
    return signals

def main():
    from .bidir_config import read_config,load_profile
    from .mysql_sink import connection_from_env
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dry-run",action="store_true")
    p.add_argument("--config",default="/etc/orbymon/bidir.json")
    a=p.parse_args();cfg=read_config(a.config);db=connection_from_env()
    try: run(db,cfg,load_profile(cfg),dry_run=a.dry_run)
    finally: db.close()
if __name__=="__main__": main()
