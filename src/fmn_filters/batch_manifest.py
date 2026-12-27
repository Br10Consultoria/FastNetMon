"""Assinaturas por arquivo e minuto, calculadas na ingestao."""

import json
import math
import hashlib

from datetime import timedelta, datetime

from .clickhouse import PAIRS_COLUMNS, COLUMNS

MAX_INTEGER = 9007199254740991

F2_NUMERIC = {
    "dst_port", "input_if", "output_if",
    "netflow_direction", "src_asn", "dst_asn",
    "total_packets", "total_bytes", "flow_records"
}

F4_NUMERIC = {
    "local_port", "remote_port",
    "input_if", "output_if",
    "packets", "bytes", "syn_packets",
    "zero_port_packets", "flows"
}

SPECS = {
    "f2": {
        "columns": PAIRS_COLUMNS,
        "bucket": "bucket_utc",
        "numeric": F2_NUMERIC,
        "metrics": (
            "flow_records",
            "total_packets",
            "total_bytes"
        ),
        "table": "orby_ip_pairs_minute",
        "token": "f2_batch_token"
    },
    "f4": {
        "columns": COLUMNS,
        "bucket": "bucket",
        "numeric": F4_NUMERIC,
        "metrics": (
            "flows", "packets", "bytes"
        ),
        "table": "flow_minute",
        "token": "f4_batch_token"
    }
}

EXCLUDED = {
    "src_latitude", "src_longitude",
    "dst_latitude", "dst_longitude"
}


def fields(spec):
    return [
        k for k in spec["columns"]
        if k not in EXCLUDED
    ]


def integer(value):
    n = float(value)

    if (
        not math.isfinite(n)
        or not n.is_integer()
        or abs(n) > MAX_INTEGER
    ):
        raise ValueError("Metrica nao suportada")

    return int(n)


def build(kind, rows):

    spec = SPECS[kind]
    result = {}

    for values in rows:

        row = dict(zip(
            spec["columns"], values
        ))

        bucket = str(row[spec["bucket"]])

        parts = []

        for k in fields(spec):

            value = row[k]

            if k in spec["numeric"]:
                parts.append(str(integer(value)))

            elif k == spec["bucket"]:
                parts.append(str(value))

            else:
                parts.append(
                    str(value).encode("utf-8").hex().upper()
                )

        h = hashlib.sha256(
            "|".join(parts).encode("utf-8")
        ).digest()

        item = result.setdefault(
            bucket, [0,0,0,0,0,0]
        )

        item[0] += 1

        for i,k in enumerate(spec["metrics"],1):
            item[i] += integer(row[k])

        item[4] ^= int.from_bytes(h[:8],"little")
        item[5] ^= int.from_bytes(h[8:16],"little")

    return result


def persist(cur,kind,source,path,rows):

    try:
        manifest = build(kind,rows)

    except (ValueError,TypeError,OverflowError):

        print(
            "BATCH_MANIFEST=SKIP",
            f"pipeline={kind}",
            "reason=unsupported_metric",
            flush=True
        )

        return

    payload = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",",":")
    )

    cur.execute(
        f"UPDATE orby_{kind}_outbox "
        "SET minute_manifest=%s "
        "WHERE source=%s AND file_name=%s",
        (payload,source,path.name)
    )

    if cur.rowcount != 1:
        raise RuntimeError(
            "Falha ao registrar assinatura"
        )

    print(
        "BATCH_MANIFEST=STAGED",
        f"pipeline={kind}",
        f"minutes={len(manifest)}",
        f"rows={len(rows)}",
        flush=True
    )


def verify(ch,kind,token,expected):

    spec = SPECS[kind]
    bucket = spec["bucket"]
    expressions = []

    for k in fields(spec):

        if k in spec["numeric"]:
            expressions.append(
                f"toString(toInt64({k}))"
            )

        elif k == bucket:
            expressions.append(
                f"toString({k},'UTC')"
            )

        else:
            expressions.append(
                f"hex(toString({k}))"
            )

    expression = ",".join(expressions)

    metrics = ",".join(
        f"sum({k}) AS m{i}"
        for i,k in enumerate(spec["metrics"],1)
    )

    invalid = " OR ".join(
        f"NOT isFinite(toFloat64({k})) "
        f"OR abs(toFloat64({k}))>{MAX_INTEGER} "
        f"OR toFloat64({k})<>floor(toFloat64({k}))"
        for k in sorted(spec["numeric"])
    )

    params = {"token":token}
    sql = f"""
        SELECT
            toString({bucket},'UTC') AS minute,
            count() AS n,
            {metrics},
            groupBitXor(
                reinterpretAsUInt64(substring(h,1,8))
            ) AS a,
            groupBitXor(
                reinterpretAsUInt64(substring(h,9,8))
            ) AS b,
            countIf({invalid}) AS bad
        FROM (
            SELECT *,
                SHA256(concatWithSeparator(
                    '|',{expression}
                )) AS h
            FROM {spec["table"]}
            WHERE {spec["token"]}={{token:String}}
        )
        GROUP BY minute
    """

    raw = ch.query(
        sql,
        params=params,
        settings={"max_execution_time":15}
    )

    if any(int(r["bad"]) for r in raw):
        return False

    actual = {
        r["minute"]: [
            int(r[k]) for k in
            ("n","m1","m2","m3","a","b")
        ]
        for r in raw
    }

    return actual == expected
