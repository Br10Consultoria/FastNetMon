"""Validacao comportamental ClickHouse/MariaDB, somente leitura."""

import time

from datetime import datetime, timedelta
from collections import Counter

from . import behavior_watch as bw
from . import behavior_history as bh
from . import scan_watch as sw
from . import scan_policy as sp
from . import udp_policy as up

from .bidir_config import read_config, load_profile
from .mysql_sink import connection_from_env
from .clickhouse import Client

FIELDS = sw.FIELDS + ("slice",)

# Primeira hora inteira posterior ao reset do piloto.
FIRST = datetime(2026, 12, 26, 20, 0)


def normalize(rows):
    output = []

    for r in rows:
        row = dict(r)

        for k in (
            "dst_port", "input_if",
            "output_if", "records", "slice"
        ):
            row[k] = int(row[k])

        for k in ("first", "last"):
            row[k] = datetime.fromisoformat(str(row[k]))

        output.append(row)

    return sorted(
        output,
        key=lambda r: tuple(r[k] for k in FIELDS)
    )


def ch_rows(ch, cfg, nets, begin, end,
            direction, proto, ports, max_seconds=25):

    ipcol, iface, face = (
        ("dst_ip", "input_if", 0)
        if direction == "in"
        else ("src_ip", "output_if", 1)
    )

    indexes = cfg["observation_ifindexes"][direction]

    if not indexes or not nets or not ports:
        raise ValueError("Configuracao incompleta")

    params = {
        "begin": str(begin),
        "end": str(end),
        "face": face
    }

    def bind(values, prefix, datatype):
        result = []

        for i, value in enumerate(values):
            key = f"{prefix}{i}"
            params[key] = value
            result.append(
                "{" + key + ":" + datatype + "}"
            )

        return ",".join(result)

    indexes_sql = bind(indexes, "iface", "UInt32")
    ports_sql = bind(ports, "port", "UInt16")

    clauses = []

    for i, (net, _) in enumerate(nets):
        key = f"net{i}"
        params[key] = str(net)

        clauses.append(
            f"isIPAddressInRange({ipcol}, "
            + "{" + key + ":String})"
        )

    networks = " OR ".join(clauses)

    protocols = {
        "tcp": "'tcp','6'",
        "udp": "'udp','17'"
    }[proto]

    sql = f"""
    SELECT
        src_ip,
        dst_ip,
        dst_port,
        input_if,
        output_if,
        sum(flow_records) AS records,
        min(bucket_utc) AS first,
        max(bucket_utc) AS last,
        intDiv(toUnixTimestamp(bucket_utc),600) AS slice
    FROM orby_ip_pairs_minute
    WHERE source='huawei'
      AND bucket_utc >= toDateTime({{begin:String}},'UTC')
      AND bucket_utc < toDateTime({{end:String}},'UTC')
      AND netflow_direction={{face:Int16}}
      AND {iface} IN ({indexes_sql})
      AND protocol IN ({protocols})
      AND dst_port > 0
      AND dst_port IN ({ports_sql})
      AND ({networks})
    GROUP BY
        src_ip,dst_ip,dst_port,
        input_if,output_if,slice
    LIMIT {bw.MAX_ROWS + 1}
    """

    raw = ch.query(
        sql,
        params=params,
        settings={"max_execution_time": max_seconds}
    )

    if len(raw) > bw.MAX_ROWS:
        raise RuntimeError("Limite ClickHouse excedido")

    return normalize(raw)


def main():
    from . import behavior_certificate as cert
    cert.invalidate()

    ch = Client.from_env(timeout=30)

    if ch is None:
        raise RuntimeError("ClickHouse indisponivel")

    cfg = read_config("/etc/orbymon/bidir.json")
    nets = sw.networks(cfg, load_profile(cfg))

    tcp = sp.load()
    udp = up.load()

    ports = {
        "tcp": tuple(sorted(
            (set(sw.RISK_PORTS)
             | set(tcp["extra_ports"])) - {25}
        )),
        "udp": tuple(udp["ports"])
    }

    end = bw.end_hour()
    begin = end - timedelta(hours=1)

    # Durante o aquecimento, testa apenas dados
    # posteriores ao reset. Nao valida uma hora inteira.
    if begin < FIRST:
        begin = FIRST
        end = min(
            sw.closed_end(),
            FIRST + timedelta(hours=1)
        )

    if end <= begin:
        print("INCONCLUSIVO: aguardando dados")
        return 0

    full = end - begin == timedelta(hours=1)

    print("=== ORBYFLOW BEHAVIOR SHADOW ===")
    print("Janela UTC:", begin, "-", end)
    print("Hora completa:", full)
    print("Modo: SOMENTE LEITURA")

    db = connection_from_env()

    results = []
    cert_hashes = {}
    observed = 0
    snapshot_rows = 0
    total_findings = 0

    try:
        with db.cursor() as cur:

            cur.execute("START TRANSACTION READ ONLY")

            for proto in ("tcp", "udp"):
                for direction in ("in", "out"):

                    print("\n===", proto, direction, "===")

                    t0 = time.perf_counter()

                    raw = bw.read_rows(
                        cur, cfg, nets, begin, end,
                        direction, proto, ports[proto]
                    )

                    maria = normalize(
                        dict(zip(FIELDS, row))
                        for row in raw
                    )

                    mt = time.perf_counter() - t0

                    t0 = time.perf_counter()

                    click = ch_rows(
                        ch, cfg, nets, begin, end,
                        direction, proto, ports[proto]
                    )

                    ct = time.perf_counter() - t0

                    mr = Counter(
                        tuple(r[k] for k in FIELDS)
                        for r in maria
                    )

                    cr = Counter(
                        tuple(r[k] for k in FIELDS)
                        for r in click
                    )

                    ma = list(
                        sw.annotate(maria, nets, direction)
                    )

                    ca = list(
                        sw.annotate(click, nets, direction)
                    )

                    threshold = (
                        tcp if proto == "tcp" else udp
                    )["horizontal_min"]

                    mf = bw.analyze(
                        ma, proto, direction, threshold
                    )

                    cf = bw.analyze(
                        ca, proto, direction, threshold
                    )

                    ms = bh.compact(ma, proto, direction)
                    cs = bh.compact(ca, proto, direction)

                    rows_ok = mr == cr
                    findings_ok = mf == cf
                    snapshot_ok = ms == cs

                    observed += len(maria)
                    snapshot_rows += len(ms)
                    total_findings += len(mf)

                    print("Grupos MariaDB:", len(maria))
                    print("Grupos ClickHouse:", len(click))
                    print("Divergencias:", sum(
                        (mr-cr).values()
                    ) + sum((cr-mr).values()))

                    print("Achados MariaDB:", len(mf))
                    print("Achados ClickHouse:", len(cf))

                    print("Snapshot MariaDB:", len(ms))
                    print("Snapshot ClickHouse:", len(cs))

                    print(f"Tempo MariaDB: {mt:.4f}s")
                    print(f"Tempo ClickHouse: {ct:.4f}s")

                    if ct > 0:
                        print(f"Desempenho: {mt/ct:.2f}x")

                    print("PARES:", "PASS" if rows_ok else "FAIL")
                    print("DETECTOR:", "PASS" if findings_ok else "FAIL")
                    print("SNAPSHOT:", "PASS" if snapshot_ok else "FAIL")

                    cert_hashes[proto+":"+direction] = cert.rows_digest(maria)
                    results.append(
                        rows_ok and findings_ok and snapshot_ok
                    )

            if (
                full and observed > 0
                and len(results) == 4 and all(results)
                and snapshot_rows <= bh.MAX_ROWS
                and total_findings <= bw.MAX_SIGNALS
            ):
                cert.publish(
                    cur,cfg,nets,begin,end,
                    ports,tcp,udp,cert_hashes
                )

    finally:
        db.rollback()
        db.close()

    print("\n=== RESULTADO FINAL ===")
    print("Grupos observados:", observed)
    print("Linhas compactadas:", snapshot_rows)
    print("Total de achados:", total_findings)

    if len(results) != 4 or not all(results):
        print("FAIL: divergencia comportamental")
        return 2

    if observed == 0:
        print("INCONCLUSIVO: sem grupos elegiveis")
    elif snapshot_rows > bh.MAX_ROWS:
        print("INCONCLUSIVO: limite de snapshot excedido")
    elif total_findings > bw.MAX_SIGNALS:
        print("INCONCLUSIVO: limite de achados excedido")
    elif not full:
        print("PASS PARCIAL: equivalencia durante aquecimento")
    else:
        print("PASS: equivalencia na janela de uma hora")

    print("Nenhum snapshot, evento ou alerta gravado.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
