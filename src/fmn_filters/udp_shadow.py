"""Comparacao UDP MariaDB/ClickHouse, somente leitura."""

import json
import time

from collections import Counter
from datetime import datetime, timedelta

from . import scan_watch as sw
from . import udp_watch as uw
from . import udp_policy as up

from .bidir_config import read_config, load_profile
from .mysql_sink import connection_from_env
from .clickhouse import Client


def normalize(rows):
    result = []

    for r in rows:
        result.append({
            "src_ip": str(r["src_ip"]),
            "dst_ip": str(r["dst_ip"]),
            "dst_port": int(r["dst_port"]),
            "input_if": int(r["input_if"]),
            "output_if": int(r["output_if"]),
            "records": int(r["records"]),
            "first": datetime.fromisoformat(str(r["first"])),
            "last": datetime.fromisoformat(str(r["last"]))
        })

    return result


def fingerprint(rows):
    return Counter(
        json.dumps(
            r,
            sort_keys=True,
            default=str,
            ensure_ascii=False
        )
        for r in rows
    )


def clickhouse_rows(ch, cfg, nets, begin, end,
                    direction, policy, max_seconds=20):

    ipcol, iface, face = (
        ("dst_ip", "input_if", 0)
        if direction == "in"
        else ("src_ip", "output_if", 1)
    )

    indexes = cfg["observation_ifindexes"][direction]

    if not indexes or not nets:
        raise ValueError("Redes ou interfaces ausentes")

    params = {
        "begin": begin.strftime("%Y-%m-%d %H:%M:%S"),
        "end": end.strftime("%Y-%m-%d %H:%M:%S"),
        "face": face
    }

    def bind_list(values, prefix, datatype):
        result = []

        for i, value in enumerate(values):
            name = f"{prefix}{i}"
            params[name] = value
            result.append("{" + name + ":" + datatype + "}")

        return ",".join(result)

    index_sql = bind_list(indexes, "iface", "UInt32")

    port_sql = bind_list(
        policy["ports"], "port", "UInt16"
    )

    clauses = []

    for i, (net, _) in enumerate(nets):
        name = f"net{i}"
        params[name] = str(net)

        clauses.append(
            f"isIPAddressInRange({ipcol}, "
            + "{" + name + ":String})"
        )

    network_sql = " OR ".join(clauses)

    sql = f"""
        SELECT
            src_ip,
            dst_ip,
            dst_port,
            input_if,
            output_if,
            sum(flow_records) AS records,
            min(bucket_utc) AS first,
            max(bucket_utc) AS last
        FROM orby_ip_pairs_minute
        WHERE source='huawei'
          AND bucket_utc >= toDateTime(
              {{begin:String}}, 'UTC')
          AND bucket_utc < toDateTime(
              {{end:String}}, 'UTC')
          AND netflow_direction={{face:Int16}}
          AND {iface} IN ({index_sql})
          AND protocol IN ('udp','17')
          AND dst_port > 0
          AND dst_port IN ({port_sql})
          AND ({network_sql})
        GROUP BY
            src_ip,
            dst_ip,
            dst_port,
            input_if,
            output_if
        LIMIT {uw.MAX_ROWS + 1}
    """

    rows = ch.query(
        sql,
        params=params,
        settings={"max_execution_time": max_seconds}
    )

    if len(rows) > uw.MAX_ROWS:
        raise RuntimeError("Limite UDP ClickHouse excedido")

    return normalize(rows)


def main():
    from . import udp_certificate as cert
    cert.invalidate()

    ch = Client.from_env(timeout=25)

    if ch is None:
        raise RuntimeError("ClickHouse nao configurado")

    cfg = read_config("/etc/orbymon/bidir.json")
    nets = sw.networks(cfg, load_profile(cfg))
    policy = up.load()

    end = uw.closed_end()
    begin = end - timedelta(minutes=sw.WINDOW)

    print("=== ORBYFLOW UDP SHADOW ===")
    print("Janela UTC:", begin, "-", end)
    print("Redes monitoradas:", len(nets))
    print("Portas:", policy["ports"])
    print("Modo: SOMENTE LEITURA")

    db = connection_from_env()

    results = []
    cert_hashes = {}
    observed = 0

    try:
        with db.cursor() as cur:

            cur.execute("START TRANSACTION READ ONLY")

            for direction in ("in", "out"):

                print("\n=== DIRECAO:", direction, "===")

                t0 = time.perf_counter()

                sql, args = uw.query(
                    cfg, nets, begin, end,
                    direction, policy
                )

                cur.execute(sql, args)
                raw = cur.fetchall()

                if len(raw) > uw.MAX_ROWS:
                    raise RuntimeError(
                        "Limite UDP MariaDB excedido"
                    )

                maria = normalize(
                    dict(zip(sw.FIELDS, r))
                    for r in raw
                )

                mt = time.perf_counter() - t0

                t0 = time.perf_counter()

                click = clickhouse_rows(
                    ch, cfg, nets, begin, end,
                    direction, policy
                )

                ct = time.perf_counter() - t0

                mf = uw.findings(
                    sw.annotate(maria, nets, direction),
                    direction, policy
                )

                cf = uw.findings(
                    sw.annotate(click, nets, direction),
                    direction, policy
                )

                mr = fingerprint(maria)
                cr = fingerprint(click)

                rows_equal = mr == cr

                findings_equal = (
                    fingerprint(mf) == fingerprint(cf)
                )

                observed += len(maria)

                print("Pares MariaDB:", len(maria))
                print("Pares ClickHouse:", len(click))

                print("Registros MariaDB:",
                      sum(r["records"] for r in maria))

                print("Registros ClickHouse:",
                      sum(r["records"] for r in click))

                print("Divergencias MariaDB:",
                      sum((mr-cr).values()))

                print("Divergencias ClickHouse:",
                      sum((cr-mr).values()))

                print("Achados MariaDB:", len(mf))
                print("Achados ClickHouse:", len(cf))

                print("Tipos MariaDB:",
                      dict(Counter(r["kind"] for r in mf)))

                print("Tipos ClickHouse:",
                      dict(Counter(r["kind"] for r in cf)))

                print(f"Tempo MariaDB: {mt:.4f}s")
                print(f"Tempo ClickHouse: {ct:.4f}s")

                if ct > 0:
                    print(f"Desempenho: {mt/ct:.2f}x")

                print("PARES:",
                      "PASS" if rows_equal else "FAIL")

                print("DETECTOR:",
                      "PASS" if findings_equal else "FAIL")

                cert_hashes[direction] = cert.rows_digest(maria)
                results.append(
                    rows_equal and findings_equal
                )

            if len(results) == 2 and all(results):
                cert.publish(
                    cur, cfg, nets, begin, end,
                    policy, cert_hashes
                )

    finally:
        db.rollback()
        db.close()

    print("\n=== RESULTADO FINAL ===")

    if not all(results) or len(results) != 2:
        print("FAIL: divergencia UDP")
        return 2

    if observed == 0:
        print("INCONCLUSIVO: nenhum grupo UDP elegivel")
        return 0

    print("PASS: equivalencia UDP nesta janela")
    print("Nenhum evento ou alerta gravado.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
