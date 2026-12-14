"""Bounded passive signals over one selected flow face, not proof of attacks."""
from collections import defaultdict
from ipaddress import ip_address, ip_network

MAX_TARGETS = 40
MIN_ORIGIN_PPS = 1000
MIN_ORIGIN_MBPS = 5
MIN_SMALL_PACKET_PPS = 10000
MAX_SMALL_BYTES = 128


def correlate(rows, pools, infra=()):
    """Group by minute of flow END, destination, port and protocol.

    Rates are estimated using counters over 60s, not instantaneous wire rates.
    Do not extrapolate distinct IP counts. Public origins are not subscribers.
    """
    networks = [ip_network(x) for x in pools]
    excluded = [ip_network(x) for x in infra]
    groups = defaultdict(lambda: defaultdict(lambda: [0.0, 0.0]))
    small = defaultdict(lambda: [0.0, 0.0])
    recirculation = 0
    for bucket, src, dst, proto, port, inp, out, b, p, count in rows:
        if inp and inp == out:
            recirculation += count
        addr = ip_address(src)
        if not any(addr in n for n in networks) or any(addr in n for n in excluded):
            continue
        s = small[(bucket, src, proto)]
        s[0] += b
        s[1] += p
        if proto in ("tcp", "udp") and port > 0:
            m = groups[(bucket, dst, proto, port)][src]
            m[0] += b
            m[1] += p
    targets = []
    for (bucket, dst, proto, port), origins in groups.items():
        eligible = [(src, b, p) for src, (b, p) in origins.items()
                    if p / 60 >= MIN_ORIGIN_PPS or b * 8 / 60e6 >= MIN_ORIGIN_MBPS]
        if len(eligible) < 2:
            continue
        eligible.sort(key=lambda x: (-x[2], -x[1], x[0]))
        targets.append(dict(at=str(bucket), dst=dst, protocol=proto, port=port,
                            origins=len(eligible), sources=[x[0] for x in eligible[:20]],
                            sources_limited=len(eligible)>20,
                            pps=round(sum(x[2] for x in eligible)/60,1),
                            mbps=round(sum(x[1] for x in eligible)*8/60e6,2)))
    targets.sort(key=lambda x: (-x["pps"], -x["mbps"], x["at"], x["dst"], x["port"]))
    packets = []
    for (bucket, src, proto), (b, p) in small.items():
        if p / 60 >= MIN_SMALL_PACKET_PPS and b / p <= MAX_SMALL_BYTES:
            packets.append(dict(at=str(bucket), src=src, protocol=proto,
                                pps=round(p/60,1), bytes_per_packet=round(b/p,1)))
    packets.sort(key=lambda x: (-x["pps"], x["at"], x["src"], x["protocol"]))
    return dict(shared_targets=targets[:MAX_TARGETS], shared_targets_total=len(targets),
                small_packets=packets[:MAX_TARGETS], small_packets_total=len(packets),
                same_interface_records=recirculation,
                qualification="sinais por minuto final do fluxo; sem prova de coordenacao, loop ou identidade")
