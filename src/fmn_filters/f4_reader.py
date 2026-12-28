"""Leitura F4 verificada por assinatura dos registros."""

import math
import hashlib
from datetime import datetime
from time import perf_counter

from . import bidir_detector as bd
from .clickhouse import Client

TEXT = (
    "direction", "scope", "pool",
    "local_ip", "subscriber_ip",
    "remote_ip", "protocol"
)

METRICS = (
    "packets", "bytes", "syn_packets",
    "zero_port_packets", "flows"
)

FIELDS = bd.COLUMNS + ("flows",)

KEYS = (
    "bucket_utc", "direction", "scope",
    "local_ip", "subscriber_ip", "remote_ip",
    "protocol", "local_port", "remote_port",
    "input_if", "output_if", "pool"
)

MAX_INTEGER = 9007199254740991


def numeric(value):

    number = float(value)

    if (
        not math.isfinite(number)
        or number < 0
        or number > MAX_INTEGER
        or not number.is_integer()
    ):
        raise ValueError("Metrica fora do formato seguro")

    return str(int(number))


def signature(rows):

    a = b = count = 0

    for row in rows:

        fields = []

        for k in FIELDS:

            v = row[k]

            if k in TEXT:
                fields.append(
                    str(v).encode("utf-8").hex().upper()
                )

            elif k == "bucket_utc":
                fields.append(str(v))

            else:
                fields.append(numeric(v))

        hashed = hashlib.sha256(
            "|".join(fields).encode("utf-8")
        ).digest()

        a ^= int.from_bytes(hashed[:8], "big")
        b ^= int.from_bytes(hashed[8:16], "big")

        count += 1

    return count, a, b


def maria_signature(cur, source, begin, end):

    expressions = []

    for k in FIELDS:

        col = f"`{k}`"

        if k in TEXT:
            expressions.append(
                f"HEX(CONVERT({col} USING utf8mb4))"
            )

        elif k == "bucket_utc":
            expressions.append(
                f"CAST({col} AS CHAR)"
            )

        else:
            expressions.append(
                f"CAST({col} AS UNSIGNED)"
            )

    invalid = " OR ".join(
        f"(`{k}`<0 OR `{k}`>{MAX_INTEGER} "
        f"OR `{k}`<>FLOOR(`{k}`))"
        for k in METRICS
    )

    fields = ",".join(expressions)

    sql = f"""
        SET STATEMENT max_statement_time=10 FOR
        SELECT
            COUNT(*),
            BIT_XOR(CAST(CONV(
                SUBSTRING(h,1,16),16,10
            ) AS UNSIGNED)),
            BIT_XOR(CAST(CONV(
                SUBSTRING(h,17,16),16,10
            ) AS UNSIGNED)),
            COALESCE(SUM(bad),0)
        FROM (
            SELECT
                SHA2(CONCAT_WS('|',{fields}),256) AS h,
                CASE WHEN {invalid}
                     THEN 1 ELSE 0 END AS bad
            FROM orby_flow_minute
            WHERE source=%s
              AND bucket_utc >= %s
              AND bucket_utc < %s
        ) AS signatures
    """

    cur.execute(sql, (source,begin,end))

    count,a,b,bad = cur.fetchone()

    if int(bad):
        raise RuntimeError("metric_format_unsupported")

    return int(count),int(a),int(b)


def click_rows(cfg, begin, end):

    ch = Client.from_env(timeout=12)

    if ch is None:
        raise RuntimeError("clickhouse_unavailable")

    limit = min(cfg["max_query_rows"],150000)

    raw = ch.query("""
        SELECT
            bucket AS bucket_utc,
            direction,scope,pool,
            local_ip,subscriber_ip,remote_ip,
            protocol,local_port,remote_port,
            input_if,output_if,
            sum(packets) AS sum_packets,
            sum(bytes) AS sum_bytes,
            sum(syn_packets) AS sum_syn_packets,
            sum(zero_port_packets) AS sum_zero_port_packets,
            sum(flows) AS sum_flows
        FROM flow_minute
        WHERE source={source:String}
          AND bucket >= toDateTime(
              {begin:String},'UTC')
          AND bucket < toDateTime(
              {end:String},'UTC')
        GROUP BY
            bucket,direction,scope,pool,
            local_ip,subscriber_ip,remote_ip,
            protocol,local_port,remote_port,
            input_if,output_if
        LIMIT {cap:UInt64}
    """,params={
        "source":cfg["source"],
        "begin":str(begin),
        "end":str(end),
        "cap":limit+1
    },settings={
        "max_execution_time":10
    })

    if len(raw)>limit:
        raise RuntimeError("row_limit_exceeded")

    rows = []

    for item in raw:

        row = dict(item)

        row["bucket_utc"] = datetime.fromisoformat(
            str(row["bucket_utc"])
        )

        for k in (
            "local_port","remote_port",
            "input_if","output_if"
        ):
            row[k] = int(row[k])

        for k in METRICS:
            value = row.pop("sum_"+k)

            if k == "flows":
                row[k] = int(value)
            else:
                row[k] = float(value)

        rows.append(row)

    # O MariaDB possui chave primaria sem o campo pool.
    # Se houver variacao de pool na mesma chave,
    # nao aceitar a agregacao do ClickHouse.
    seen = set()

    for row in rows:

        key = tuple(row[k] for k in KEYS[:-1])

        if key in seen:
            raise RuntimeError("pool_key_conflict")

        seen.add(key)

    return rows


def ordered(rows):

    return sorted(
        rows,
        key=lambda r: tuple(r[k] for k in KEYS)
    )


def verified_rows(cur,cfg,begin,end):

    started = perf_counter()

    if cfg["source"] != "huawei":
        raise RuntimeError("unsupported_source")

    rows = click_rows(cfg,begin,end)

    if not rows:
        raise RuntimeError("empty_window")

    expected = maria_signature(
        cur,cfg["source"],begin,end
    )

    actual = signature(rows)

    if expected != actual:
        raise RuntimeError("signature_mismatch")

    for row in rows:
        row.pop("flows")

    elapsed = perf_counter()-started

    print(
        "F4_BACKEND=CLICKHOUSE",
        "mode=verified",
        f"groups={len(rows)}",
        f"seconds={elapsed:.4f}",
        "parity=PASS",
        flush=True
    )

    return ordered(rows)


def read_rows(cur,cfg,begin,end):

    try:
        return verified_rows(cur,cfg,begin,end)

    except Exception as exc:

        print(
            "F4_BACKEND=MARIADB",
            "mode=fallback",
            f"error={type(exc).__name__}",
            f"reason={str(exc)[:100]}",
            flush=True
        )

        rows = bd._fetch(
            cur,bd.SQL_ROWS,
            (cfg["source"],begin,end),
            bd.COLUMNS,
            cfg["max_query_rows"]
        )

        return ordered(rows)
