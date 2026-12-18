"""Observed public source-port diversity per NETMAP candidate, not NAT session count.

Uses the existing five-minute Huawei nfcapd scan (post-NAT only).
Sampled NetStream cannot establish concurrent NAT translations or exhaustion.
"""
from collections import defaultdict
from ipaddress import IPv4Address

MAX_GROUPS = 3500
MAX_UNIQUE_PORTS = 120000
MAX_RESULTS = 3500


class Collector:
    def __init__(self, snapshot):
        self.snapshot = snapshot
        self.ports = defaultdict(set)
        self.records = defaultdict(int)
        self.total = 0
        self.capped = False

    def add(self, private_ip, public_ip, protocol, public_port):
        if self.capped or protocol not in ("tcp", "udp") or not 1 <= public_port <= 65535:
            return
        key = (private_ip, public_ip, protocol)
        if key not in self.ports and len(self.ports) >= MAX_GROUPS:
            self.capped = True
            return
        ports = self.ports[key]
        if public_port not in ports:
            if self.total >= MAX_UNIQUE_PORTS:
                self.capped = True
                return
            ports.add(public_port)
            self.total += 1
        self.records[key] += 1

    def capacity(self, private_ip, public_ip, protocol):
        private = IPv4Address(private_ip)
        public = IPv4Address(public_ip)
        ranges = []
        for a, b, proto, lo, hi in self.snapshot[2]:
            if proto != protocol or public not in b:
                continue
            mapped = IPv4Address(int(a.network_address) +
                                 int(public) - int(b.network_address))
            if mapped == private:
                ranges.append((lo, hi))
        if not ranges:
            return 0
        ranges.sort()
        count = 0
        left, right = ranges[0]
        for lo, hi in ranges[1:]:
            if lo <= right + 1:
                right = max(right, hi)
            else:
                count += right - left + 1
                left, right = lo, hi
        return count + right - left + 1

    def summarize(self):
        if self.capped:
            return dict(rows=[], capped=True, groups=len(self.ports),
                        observed_port_keys=self.total)
        rows = []
        for (private, public, proto), ports in self.ports.items():
            allowed = self.capacity(private, public, proto)
            if not allowed:
                continue
            count = len(ports)
            rows.append(dict(private_ip=private, public_ip=public,
                             protocol=proto, distinct_ports=count,
                             allocated_ports=allowed,
                             observed_pct=round(count * 100 / allowed, 2),
                             flow_records=self.records[(private,public,proto)]))
        rows.sort(key=lambda x:(-x["observed_pct"],-x["distinct_ports"],
                                x["private_ip"],x["protocol"]))
        return dict(rows=rows[:MAX_RESULTS], capped=False,
                    groups=len(rows), observed_port_keys=self.total)


INSERT = """INSERT INTO orbymon_private.orby_cgnat_port_activity
 (bucket_end,if_index,private_ip,public_ip,protocol,distinct_ports,
  allocated_ports,observed_pct,flow_records,mapping_effective_utc)
 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
 ON DUPLICATE KEY UPDATE distinct_ports=VALUES(distinct_ports),
 allocated_ports=VALUES(allocated_ports),observed_pct=VALUES(observed_pct),
 flow_records=VALUES(flow_records),mapping_effective_utc=VALUES(mapping_effective_utc)"""


def persist(db, report, end, if_index):
    """Persist only fully observed, untruncated, NETMAP-attributed five-minute windows."""
    data = report.get("port_activity") or {}
    if data.get("capped"):
        print("PORTAS NETMAP: limite de diversidade excedido, janela descartada", flush=True)
        return 0
    rows = data.get("rows") or []
    with db.cursor() as cur:
        # A janela e reprocessada a cada minuto com atraso nominal. Replace
        # apenas esta janela/face para que os resultados sejam idempotentes.
        cur.execute("""DELETE FROM orbymon_private.orby_cgnat_port_activity
                       WHERE bucket_end=%s AND if_index=%s""", (end, if_index))
        if rows:
            payload=[(end,if_index,r["private_ip"],r["public_ip"],r["protocol"],
                      r["distinct_ports"],r["allocated_ports"],r["observed_pct"],
                      r["flow_records"],report["valid_from"].replace("T"," ")[:19])
                     for r in rows]
            cur.executemany(INSERT,payload)
        cur.execute("""DELETE FROM orbymon_private.orby_cgnat_port_activity
                       WHERE bucket_end<UTC_TIMESTAMP()-INTERVAL 7 DAY LIMIT 5000""")
    db.commit()
    return len(rows)
