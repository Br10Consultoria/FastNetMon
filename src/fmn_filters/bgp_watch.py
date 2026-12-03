"""Observacao passiva de picos por destino dos clientes BGP, F2 Huawei."""
import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network, ip_address
from .transit_customers import validate_customers, own_prefixes

# Limiares iniciais conservadores: PPS, Mbps, IPs remotos observados.
LIMITS = {"udp": (50000,400,8), "tcp": (80000,600,8), "icmp": (15000,80,5), "icmpv6": (15000,80,5)}
MAX_ROWS = 50000

def query(cfg, customers, start, end):
    indexes = cfg["observation_ifindexes"]["in"]
    if cfg["source"] != "huawei" or not indexes or any(type(i) is not int or i <= 0 for i in indexes):
        raise ValueError("Configure bordas de entrada Huawei")
    cond, vals = [], []
    for c in customers:
        for cidr in c["cidrs"]:
            n = ip_network(cidr)
            cond.append("(LENGTH(INET6_ATON(dst_ip))=%s AND INET6_ATON(dst_ip) BETWEEN UNHEX(%s) AND UNHEX(%s))")
            vals.extend((len(n.network_address.packed),n.network_address.packed.hex(),n.broadcast_address.packed.hex()))
    if not cond:
        raise ValueError("Sem clientes BGP")
    sql = ("SET STATEMENT max_statement_time=20 FOR SELECT bucket_utc,dst_ip,protocol,input_if,"
           "SUM(total_packets),SUM(total_bytes),COUNT(DISTINCT src_ip),SUM(flow_records) "
           "FROM orby_ip_pairs_minute WHERE source='huawei' AND netflow_direction=0 AND "
           "bucket_utc >= %s AND bucket_utc < %s AND input_if IN (" + ",".join(["%s"]*len(indexes)) + ") AND ("
           + " OR ".join(cond) + ") GROUP BY bucket_utc,dst_ip,protocol,input_if LIMIT %s")
    return sql, (start,end,*indexes,*vals,MAX_ROWS+1)

def detect(rows, customers, start):
    nets = [(ip_network(cidr),c) for c in customers for cidr in c["cidrs"]]
    series = defaultdict(dict)
    for bucket,dst,proto,iface,packets,bytes_,sources,records in rows:
        proto = str(proto).lower()
        proto = {"6":"tcp","17":"udp","1":"icmp","58":"icmpv6"}.get(proto,proto)
        if proto not in LIMITS:
            continue
        # Mantem cada face de entrada separada: nao soma caminhos possivelmente duplicados.
        pps, mbps = float(packets)/60, float(bytes_)*8/60e6
        p,m,s = LIMITS[proto]
        if pps >= p and mbps >= m and int(sources) >= s:
            series[(dst,proto,iface)][bucket] = (pps,mbps,int(sources),int(records))
    out = []
    for (dst,proto,iface), minutes in series.items():
        a,b = minutes.get(start),minutes.get(start+timedelta(minutes=1))
        if not a or not b:
            continue
        ip = ip_address(dst)
        c = next((c for n,c in nets if n.version == ip.version and ip in n),None)
        if c:
            out.append((c["asn"],c["name"],dst,proto,iface,max(a[0],b[0]),max(a[1],b[1]),min(a[2],b[2]),a[3]+b[3]))
    return out

def run(db,cfg,profile,end=None,dry_run=False):
    customers = validate_customers(cfg.get("transit_customers",[]),own_prefixes(cfg,profile))
    end = end or datetime.now(timezone.utc).replace(tzinfo=None,second=0,microsecond=0)-timedelta(minutes=4)
    start = end-timedelta(minutes=2)
    try:
        with db.cursor() as cur:
            rows = []
            if customers:
                sql,args = query(cfg,customers,start,end)
                cur.execute(sql,args)
                rows = cur.fetchall()
                if len(rows)>MAX_ROWS:
                    raise RuntimeError("Janela excedeu limite; sem resultado parcial")
            signals = detect(rows,customers,start)
            if not dry_run:
                cur.execute("DELETE FROM orby_bgp_watch WHERE bucket_end=%s",(end,))
                if signals:
                    cur.executemany("INSERT INTO orby_bgp_watch(bucket_end,asn,customer,dst_ip,protocol,input_if,pps,mbps,remote_ips,records) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",[(end,*s) for s in signals])
                cur.execute("INSERT INTO orby_bgp_watch_checks(bucket_end,observed,signals,checked_at) VALUES (%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE observed=VALUES(observed),signals=VALUES(signals),checked_at=VALUES(checked_at)",(end,len(rows),len(signals)))
                for table in ("orby_bgp_watch","orby_bgp_watch_checks"):
                    cur.execute("DELETE FROM "+table+" WHERE bucket_end<%s",(end-timedelta(days=30),))
        if not dry_run: db.commit()
    except Exception:
        db.rollback()
        raise
    print("BGP watch: clientes=%d janela=%s a %s grupos=%d candidatos=%d dry_run=%s"%(len(customers),start,end,len(rows),len(signals),dry_run))
    return signals

def main():
    from .bidir_config import read_config,load_profile
    from .mysql_sink import connection_from_env
    p=argparse.ArgumentParser()
    p.add_argument("--dry-run",action="store_true")
    a=p.parse_args()
    cfg=read_config("/etc/orbymon/bidir.json")
    db=connection_from_env()
    try:
        run(db,cfg,load_profile(cfg),dry_run=a.dry_run)
    finally:
        db.close()

if __name__=="__main__":
    main()
