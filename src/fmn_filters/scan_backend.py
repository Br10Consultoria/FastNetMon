"""Leitor TCP ClickHouse com validacao integral e fallback."""

from collections import Counter
from datetime import datetime
from time import perf_counter

from . import scan_watch as sw
from .clickhouse import Client


def read_click(cfg, nets, begin, end,
               direction, audit_ports, policy):

    ch = Client.from_env(timeout=12)

    if ch is None:
        raise RuntimeError("ClickHouse indisponivel")

    ipcol, iface, face = (
        ("dst_ip", "input_if", 0)
        if direction == "in"
        else ("src_ip", "output_if", 1)
    )

    indexes = cfg["observation_ifindexes"][direction]

    if not indexes or not nets:
        raise ValueError("Configuracao incompleta")

    params = {
        "begin": str(begin),
        "end": str(end),
        "face": face
    }

    def bind(value, datatype):
        name = "p" + str(len(params))
        params[name] = value
        return "{" + name + ":" + datatype + "}"

    indexes_sql = ",".join(
        bind(i, "UInt32") for i in indexes
    )

    selected = sorted(
        set(sw.RISK_PORTS)
        | set(audit_ports)
        | set(
            (policy or sw.scan_policy.DEFAULT)
            ["extra_ports"]
        )
    )

    ports_sql = ",".join(
        bind(p, "UInt16") for p in selected
    )

    clauses = []

    for net, label in nets:

        param = bind(str(net), "String")

        family = (
            "isIPv4String"
            if net.version == 4
            else "isIPv6String"
        )

        clauses.append(
            f"({family}({ipcol}) AND "
            f"isIPAddressInRange({ipcol},{param}))"
        )

    network_sql = " OR ".join(clauses)

    sql = f"""
        SELECT
            src_ip,dst_ip,dst_port,
            input_if,output_if,
            sum(flow_records) AS records,
            min(bucket_utc) AS first,
            max(bucket_utc) AS last
        FROM orby_ip_pairs_minute
        WHERE source='huawei'
          AND bucket_utc >= toDateTime(
              {{begin:String}},'UTC')
          AND bucket_utc < toDateTime(
              {{end:String}},'UTC')
          AND netflow_direction={{face:Int16}}
          AND {iface} IN ({indexes_sql})
          AND protocol IN ('tcp','6')
          AND dst_port>0
          AND ({network_sql})
          AND (
              dst_port<=1024
              OR dst_port IN ({ports_sql})
          )
        GROUP BY
            src_ip,dst_ip,dst_port,
            input_if,output_if
        LIMIT {sw.MAX_ROWS+1}
    """

    raw = ch.query(
        sql,
        params=params,
        settings={"max_execution_time": 8}
    )

    if len(raw) > sw.MAX_ROWS:
        raise RuntimeError("Limite de grupos excedido")

    rows = []

    for item in raw:

        row = dict(item)

        for k in (
            "dst_port", "input_if",
            "output_if", "records"
        ):
            row[k] = int(row[k])

        for k in ("first", "last"):
            row[k] = datetime.fromisoformat(
                str(row[k])
            )

        rows.append(row)

    return rows


def key(row):
    return tuple(row[k] for k in sw.FIELDS)


def guarded_rows(maria, cfg, nets, begin, end,
                 direction, audit_ports, policy):

    started = perf_counter()

    try:

        click = read_click(
            cfg, nets, begin, end,
            direction, audit_ports, policy
        )

        m = Counter(map(key, maria))
        c = Counter(map(key, click))

        elapsed = perf_counter() - started

        if m != c:

            print(
                "SCAN_BACKEND=MARIADB "
                "reason=divergence",
                f"direction={direction}",
                f"missing={sum((m-c).values())}",
                f"extra={sum((c-m).values())}",
                flush=True
            )

            return maria

        if not maria:

            print(
                "SCAN_BACKEND=MARIADB "
                "reason=empty_window",
                f"direction={direction}",
                flush=True
            )

            return maria

        # Preserva a ordem original do MariaDB.
        # Evita alterar a selecao das evidencias.
        indexed = {
            key(row): row for row in click
        }

        result = [
            indexed[key(row)] for row in maria
        ]

        print(
            "SCAN_BACKEND=CLICKHOUSE",
            "mode=guarded",
            f"direction={direction}",
            f"groups={len(result)}",
            f"seconds={elapsed:.4f}",
            "parity=PASS",
            flush=True
        )

        return result

    except Exception as exc:

        print(
            "SCAN_BACKEND=MARIADB",
            "reason=clickhouse_error",
            f"direction={direction}",
            f"error={type(exc).__name__}",
            flush=True
        )

        return maria
