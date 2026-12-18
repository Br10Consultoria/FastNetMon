"""Observed public source-port diversity per NETMAP candidate, not NAT session count.

Uses the existing five-minute Huawei nfcapd scan (post-NAT only).
Sampled NetStream cannot establish concurrent NAT translations or exhaustion.
"""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address

MAX_GROUPS = 3500
MAX_UNIQUE_PORTS = 120000
MAX_RESULTS = 3500
# Evidence is bounded independently from the primary source-port counters.
MAX_DESTINATIONS = 10000
MAX_DESTINATION_PORT_PAIRS = 100000
MAX_DESTINATIONS_PER_GROUP = 6
MIN_DETAIL_PORTS = 20


class Collector:
    def __init__(self, snapshot):
        self.snapshot = snapshot
        self.ports = defaultdict(set)
        self.records = defaultdict(int)
        self.total = 0
        self.capped = False
        self.destinations = {}
        self.endpoint_port_pairs = 0
        self.destinations_capped = False

    def observe_destination(self, private_ip, public_ip, protocol, source_port,
                            remote_ip, remote_port, bytes_est, packets_est,
                            first, last, tcp_flags=""):
        """Bounded endpoint evidence; cannot infer application or concurrent NAT."""
        if self.destinations_capped or protocol not in ("tcp", "udp"):
            return
        if not 1 <= source_port <= 65535 or not 0 <= remote_port <= 65535:
            return
        key = (private_ip, public_ip, protocol, remote_ip, remote_port)
        item = self.destinations.get(key)
        if item is None:
            if len(self.destinations) >= MAX_DESTINATIONS:
                self.destinations_capped = True
                self.destinations.clear()
                return
            item = [set(), 0, 0.0, 0.0, first, last, Counter()]
            self.destinations[key] = item
        seen, count, volume, packets, earliest, latest, flags = item
        if source_port not in seen:
            if self.endpoint_port_pairs >= MAX_DESTINATION_PORT_PAIRS:
                self.destinations_capped = True
                self.destinations.clear()
                return
            seen.add(source_port)
            self.endpoint_port_pairs += 1
        item[1] += 1
        item[2] += float(bytes_est)
        item[3] += float(packets_est)
        item[4] = min(earliest, first)
        item[5] = max(latest, last)
        if protocol == "tcp":
            value = str(tcp_flags).upper() if tcp_flags else "-"
            if len(value) > 8 or any(ch not in "FSRPAUEC" for ch in value):
                value = "-"
            flags[value] += 1

    def detail_rows(self, activity_rows):
        """Only high-diversity origins; top six destination tuples per group."""
        if self.capped or self.destinations_capped:
            return dict(rows=[], capped=True)
        qualified = {(row["private_ip"], row["public_ip"], row["protocol"])
                     for row in activity_rows
                     if row["distinct_ports"] >= MIN_DETAIL_PORTS}
        by_origin = defaultdict(list)
        for key, values in self.destinations.items():
            origin = key[:3]
            if origin not in qualified:
                continue
            source_ports, count, volume, packets, first, last, flags = values
            flag_items = sorted(flags.items(), key=lambda x: (-x[1], x[0]))
            flag_label = ",".join("%s:%d" % (key, total)
                                  for key, total in flag_items[:12])
            if len(flag_items) > 12:
                flag_label += ",outros:%d" % sum(v for _, v in flag_items[12:])
            by_origin[origin].append(dict(
                private_ip=key[0], public_ip=key[1], protocol=key[2],
                remote_ip=key[3], remote_port=key[4],
                distinct_ports=len(source_ports), flow_records=count,
                public_ports_sample=",".join(str(n) for n in sorted(source_ports)[:8]),
                tcp_flags_summary=flag_label,
                bytes_est=round(volume, 2), packets_est=round(packets, 2),
                first_seen=first, last_seen=last))
        details = []
        for origin, items in by_origin.items():
            ordered = sorted(items, key=lambda x:
                             (-x["distinct_ports"], -x["flow_records"],
                              x["remote_ip"], x["remote_port"]))
            for row in ordered[:MAX_DESTINATIONS_PER_GROUP]:
                row["destinations_total"] = len(items)
                details.append(row)
        return dict(rows=details, capped=False)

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
        selected = rows[:MAX_RESULTS]
        detail = self.detail_rows(selected)
        return dict(rows=selected, capped=False,
                    groups=len(rows), observed_port_keys=self.total,
                    destination_rows=detail["rows"],
                    destinations_capped=detail["capped"])


DETAIL_INSERT = """INSERT INTO orbymon_private.orby_cgnat_port_destinations
 (bucket_end,if_index,private_ip,public_ip,protocol,remote_ip,remote_port,
  distinct_ports,flow_records,bytes_est,packets_est,first_seen,last_seen,
  destinations_total,public_ports_sample,tcp_flags_summary)
 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""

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
    details = [] if data.get("destinations_capped") else data.get("destination_rows", [])
    if data.get("destinations_capped"):
        print("PORTAS NETMAP: destinos excederam limite; detalhes omitidos, contagens preservadas", flush=True)
    with db.cursor() as cur:
        # A janela e reprocessada a cada minuto com atraso nominal. Replace
        # apenas esta janela/face para que os resultados sejam idempotentes.
        cur.execute("""DELETE FROM orbymon_private.orby_cgnat_port_activity
                       WHERE bucket_end=%s AND if_index=%s""", (end, if_index))
        cur.execute("""DELETE FROM orbymon_private.orby_cgnat_port_destinations
                       WHERE bucket_end=%s AND if_index=%s""", (end, if_index))
        if rows:
            payload=[(end,if_index,r["private_ip"],r["public_ip"],r["protocol"],
                      r["distinct_ports"],r["allocated_ports"],r["observed_pct"],
                      r["flow_records"],report["valid_from"].replace("T"," ")[:19])
                     for r in rows]
            cur.executemany(INSERT,payload)
        if details:
            payload=[(end, if_index, d["private_ip"], d["public_ip"],
                      d["protocol"], d["remote_ip"], d["remote_port"],
                      d["distinct_ports"], d["flow_records"], d["bytes_est"],
                      d["packets_est"],
                      datetime.fromtimestamp(
                          d["first_seen"], timezone.utc).replace(tzinfo=None),
                      datetime.fromtimestamp(
                          d["last_seen"], timezone.utc).replace(tzinfo=None),
                      d["destinations_total"], d["public_ports_sample"],
                      d["tcp_flags_summary"]) for d in details]
            cur.executemany(DETAIL_INSERT, payload)
        cur.execute("""DELETE FROM orbymon_private.orby_cgnat_port_destinations
                       WHERE bucket_end<UTC_TIMESTAMP()-INTERVAL 7 DAY LIMIT 5000""")
        cur.execute("""DELETE FROM orbymon_private.orby_cgnat_port_activity
                       WHERE bucket_end<UTC_TIMESTAMP()-INTERVAL 7 DAY LIMIT 5000""")
    db.commit()
    return len(rows)

def main(argv=None):
    """Análise pontual de janela histórica, SOMENTE LEITURA de arquivos e DB."""
    import argparse
    from . import cgnat_live, cgnat_outbound
    from .bidir_config import read_config, load_profile
    from .netmap_versions import select_snapshot
    from .mysql_sink import connection_from_env
    from .notify_threat_netmap import load_db_env

    p = argparse.ArgumentParser(description="Investigar portas e destinos observados (sem bloqueio)")
    p.add_argument("--private", required=True, help="IP privado IPv4 candidato")
    p.add_argument("--public", required=True, help="IP publico IPv4 pos-NAT")
    p.add_argument("--end", required=True, help="fim da janela UTC, ex: 2026-12-18T14:50:00Z")
    args = p.parse_args(argv)

    private, public = str(IPv4Address(args.private)), str(IPv4Address(args.public))
    timestamp = datetime.fromisoformat(args.end.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        p.error("--end exige UTC ou offset explicito")
    now = datetime.now(timezone.utc)
    if not now-timedelta(hours=48) <= timestamp <= now:
        p.error("Janela fora das ultimas 48 horas")
    timestamp = timestamp.astimezone(timezone.utc)
    if timestamp.second or timestamp.microsecond or timestamp.minute % 5:
        p.error("Janela deve terminar em minuto multiplo de 5, segundo 00")
    end = timestamp.replace(tzinfo=None)

    load_db_env("/etc/orbymon/pipeline.env")
    db = connection_from_env(read_timeout=15, write_timeout=15)
    try:
        _, snapshot = select_snapshot(db, end)
    finally:
        db.close()
    if snapshot is None:
        print("NETMAP historico indisponivel; nenhuma atribuicao sera inventada", flush=True)
        return 1

    cfg = cgnat_outbound.load()
    bidir = read_config("/etc/orbymon/bidir.json")
    profile = load_profile(bidir)
    cfg["infrastructure"] += profile.get("infrastructure_public_cidrs", []) + (
        bidir.get("extra_infrastructure_cidrs", []))
    cfg["cgnat_pools"] = cgnat_outbound.effective_pools(cfg, profile)

    privates = {}
    reports = cgnat_live.collect(cfg, end, ip=public, snapshot=snapshot,
                                 private_reports=privates)
    complete = False
    found = False
    for report in reports:
        if report["interface"]["role"] != "post_nat":
            continue
        if report["state"] != "observed":
            print("Janela incompleta/sem dados:", report["state"],
                  report["coverage"], flush=True)
            continue
        complete = True
        p_report = privates.get(report["interface"]["index"])
        if not p_report:
            continue
        data = p_report.get("port_activity") or {}
        if data.get("capped"):
            print("Limite de portas excedido; detalhes indisponiveis", flush=True)
            return 1
        if data.get("destinations_capped"):
            print("Limite de destinos excedido; detalhes omitidos", flush=True)
        for row in data.get("rows", []):
            if row["private_ip"] != private or row["public_ip"] != public:
                continue
            found = True
            print("JANELA", timestamp.isoformat(), "IFINDEX", report["interface"]["index"],
                  "IP_PRIVADO", private, "IP_PUBLICO", public,
                  "PROTOCOLO", row["protocol"],
                  "PORTAS_OBSERVADAS", row["distinct_ports"],
                  "FAIXA_NETMAP", row["allocated_ports"],
                  "FLUXOS", row["flow_records"], flush=True)
            if row["distinct_ports"] < MIN_DETAIL_PORTS:
                print("Detalhes por destino omitidos: menos de 20 portas observadas", flush=True)
            for d in data.get("destination_rows", []):
                if (d["private_ip"], d["public_ip"], d["protocol"]) != (
                        private, public, row["protocol"]):
                    continue
                print("DESTINO", d["remote_ip"], "PORTA", d["remote_port"],
                      "PORTAS_ORIGEM_DISTINTAS", d["distinct_ports"],
                      "FLUXOS", d["flow_records"], "BYTES_ESTIMADOS", d["bytes_est"],
                      "TOTAL_DESTINOS", d["destinations_total"],
                      "FLAGS_TCP_FLUXOS", d["tcp_flags_summary"] or "nao_aplicavel",
                      flush=True)
    if not complete:
        return 1
    if not found:
        print("Sem atribuicao univoca deste IP na janela informada", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
