import os
import sys
import time
import json

from pathlib import Path
from datetime import datetime, timedelta
from collections import Counter

sys.path.insert(0, "/opt/orbymon/src")

from fmn_filters import scan_watch as sw
from fmn_filters import scan_policy
from fmn_filters import firewall_audit
from fmn_filters.bidir_config import read_config, load_profile
from fmn_filters.mysql_sink import connection_from_env
from fmn_filters.clickhouse import Client
from fmn_filters.admin.config_store import read_env

ch = Client.from_env(timeout=25)

assert ch is not None, "ClickHouse indisponivel"

cfg = read_config("/etc/orbymon/bidir.json")
profile = load_profile(cfg)

nets = sw.networks(cfg, profile)
policy = scan_policy.load()
audit_rules = firewall_audit.load()

end = sw.closed_end()
begin = end - timedelta(minutes=10)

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

def clickhouse_rows(direction, audit_ports):

    ipcol, iface, face = (
        ("dst_ip", "input_if", 0)
        if direction == "in"
        else ("src_ip", "output_if", 1)
    )

    indexes = cfg["observation_ifindexes"][direction]

    assert indexes
    assert nets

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
            result.append(
                "{" + name + ":" + datatype + "}"
            )

        return ",".join(result)

    index_sql = bind_list(
        indexes, "iface", "UInt32"
    )

    selected = sorted(
        set(sw.RISK_PORTS)
        | set(audit_ports)
        | set(policy["extra_ports"])
    )

    port_sql = bind_list(
        selected, "port", "UInt16"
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
        WHERE source = 'huawei'
          AND bucket_utc >= toDateTime(
              {{begin:String}}, 'UTC')
          AND bucket_utc < toDateTime(
              {{end:String}}, 'UTC')
          AND netflow_direction = {{face:Int16}}
          AND {iface} IN ({index_sql})
          AND protocol IN ('tcp', '6')
          AND dst_port > 0
          AND ({network_sql})
          AND (
              dst_port <= 1024
              OR dst_port IN ({port_sql})
          )
        GROUP BY
            src_ip,
            dst_ip,
            dst_port,
            input_if,
            output_if
        LIMIT {sw.MAX_ROWS + 1}
    """

    rows = ch.query(
        sql,
        params=params,
        settings={"max_execution_time": 20}
    )

    if len(rows) > sw.MAX_ROWS:
        raise RuntimeError(
            "Limite excedido: janela incompleta"
        )

    return normalize(rows)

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

print("=== ORBYFLOW SCAN SHADOW ===")
print("Janela UTC:", begin, "-", end)
print("Redes monitoradas:", len(nets))

print("Modo: SOMENTE LEITURA")

db = connection_from_env()

from fmn_filters.scan_certificate import (
    rows_digest, minute_totals, publish
)
results = []
cert_hashes = {}

try:
    with db.cursor() as cur:

        cur.execute("START TRANSACTION READ ONLY")

        for direction in ("in", "out"):

            ports = [
                r["port"]
                for r in audit_rules
                if r["enabled"]
                and r["direction"] in (
                    direction, "both"
                )
            ]

            print("\n=== DIRECAO:", direction, "===")

            t0 = time.perf_counter()

            maria = normalize(
                sw.read_rows(
                    cur,
                    cfg,
                    nets,
                    begin,
                    end,
                    direction,
                    audit_ports=ports,
                    policy=policy
                )
            )

            maria_seconds = time.perf_counter() - t0

            t0 = time.perf_counter()

            click = clickhouse_rows(
                direction, ports
            )

            click_seconds = time.perf_counter() - t0

            mf = sw.findings(
                sw.annotate(maria, nets, direction),
                direction, audit_rules, policy, end
            )

            cf = sw.findings(
                sw.annotate(click, nets, direction),
                direction, audit_rules, policy, end
            )

            mr = fingerprint(maria)
            cr = fingerprint(click)

            only_maria = sum((mr - cr).values())
            only_click = sum((cr - mr).values())

            rows_equal = mr == cr
            findings_equal = (
                fingerprint(mf) == fingerprint(cf)
            )

            print("Pares MariaDB:", len(maria))
            print("Pares ClickHouse:", len(click))

            print("Registros MariaDB:",
                  sum(r["records"] for r in maria))

            print("Registros ClickHouse:",
                  sum(r["records"] for r in click))

            print("Divergencias MariaDB:", only_maria)
            print("Divergencias ClickHouse:", only_click)

            print("Achados MariaDB:", len(mf))
            print("Achados ClickHouse:", len(cf))

            print("Tipos MariaDB:",
                  dict(Counter(r["kind"] for r in mf)))

            print("Tipos ClickHouse:",
                  dict(Counter(r["kind"] for r in cf)))

            print(f"Tempo MariaDB: {maria_seconds:.4f}s")
            print(f"Tempo ClickHouse: {click_seconds:.4f}s")

            if click_seconds > 0:
                print(
                    f"Razao de desempenho: "
                    f"{maria_seconds/click_seconds:.2f}x"
                )

            print("PARES:", "PASS" if rows_equal else "FAIL")
            print("DETECTOR:",
                  "PASS" if findings_equal else "FAIL")

            cert_hashes[direction] = rows_digest(maria)
            results.append(
                rows_equal
                and findings_equal
                and bool(maria)
            )

        cert_totals = minute_totals(cur, begin, end)

finally:
    db.rollback()
    db.close()

print("\n=== RESULTADO FINAL ===")

if all(results) and len(results) == 2:
    publish(
        cfg, nets, begin, end,
        audit_rules, policy,
        cert_hashes, cert_totals
    )
    print("PASS: equivalencia nesta janela")
else:
    print("FAIL/INCONCLUSIVO: revisar divergencias ou cobertura")
    raise SystemExit(2)

print("Nenhum evento ou alerta gravado.")
