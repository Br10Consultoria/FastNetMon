"""Leitor F4 com integridade baseada na outbox.

Nao consulta o detalhado MariaDB no caminho prioritario.
Fallback integral quando a cobertura nao for confirmada.
"""

import json
import re
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from time import perf_counter

from . import batch_manifest as bm
from . import bidir_detector as bd
from . import f4_reader as fr

from .clickhouse import Client, Sink

ROOT = Path("/var/lib/orbymon/flows/huawei")


def combine(a, b):

    for i in range(4):
        a[i] += int(b[i])

    a[4] ^= int(b[4])
    a[5] ^= int(b[5])


def expected_window(cur, cfg, begin, end):

    if cfg["source"] != "huawei":
        raise RuntimeError("unsupported_source")

    # O decoder limita eventos futuros a cinco minutos.
    # Considera todos os checkpoints potencialmente
    # relacionados a janela, inclusive arquivos atrasados.

    cur.execute("""
        SELECT
            c.file_name,
            c.file_size,
            c.file_mtime_ns,
            o.token,
            o.state,
            o.delivery_version,
            o.row_count,
            o.minute_manifest,
            o.manifest_verified_at
        FROM orby_flow_ingested_files c
        LEFT JOIN orby_f4_outbox o
          ON o.source=c.source
         AND o.file_name=c.file_name
        WHERE c.source=%s
          AND c.ingested_at >= %s
    """, (
        cfg["source"],
        begin-timedelta(minutes=6)
    ))

    records = cur.fetchall()

    expected = defaultdict(lambda: [0]*6)
    tokens = set()
    confirmed = {}

    for record in records:

        (
            name,size,mtime,token,state,
            version,count,manifest,verified
        ) = record

        if manifest is None:
            raise RuntimeError("missing_manifest")

        data = json.loads(manifest)

        if sum(int(v[0]) for v in data.values()) != int(count):
            raise RuntimeError("manifest_count_mismatch")

        relevant = {
            k:v for k,v in data.items()
            if str(begin) <= k < str(end)
        }

        wanted = "f4:" + Sink.token(
            "huawei",name,int(size),int(mtime)
        )

        valid = (
            token == wanted
            and state == "delivered"
            and int(version) == 2
            and verified is not None
        )

        if valid:
            confirmed[name] = (
                int(size),int(mtime)
            )

        if not relevant:
            continue

        if not valid:
            raise RuntimeError("unverified_batch")

        if not re.fullmatch(
            r"f4:huawei:nfcapd\.[0-9]{14}:[0-9]+:[0-9]+",
            token
        ):
            raise RuntimeError("invalid_token")

        tokens.add(token)

        for minute,values in relevant.items():

            if len(values) != 6:
                raise RuntimeError("invalid_manifest")

            combine(expected[minute],values)

    zone = ZoneInfo("America/Bahia")

    at = begin-timedelta(minutes=5)
    files = 0

    while at < end:

        name = at.replace(
            tzinfo=timezone.utc
        ).astimezone(zone).strftime(
            "nfcapd.%Y%m%d%H%M%S"
        )

        path = ROOT/name

        if name not in confirmed:
            raise RuntimeError(
                "unconfirmed_file:"+name
            )

        if not path.is_file() or path.is_symlink():
            raise RuntimeError("missing_file")

        st = path.stat()

        if confirmed[name] != (
            st.st_size,st.st_mtime_ns
        ):
            raise RuntimeError("changed_file")

        at += timedelta(seconds=30)
        files += 1

    if len(expected) != int(
        (end-begin).total_seconds()//60
    ):
        raise RuntimeError("incomplete_minutes")

    if not tokens or len(tokens)>1000:
        raise RuntimeError("invalid_token_count")

    return dict(expected),sorted(tokens),files


def click_rows(cfg,begin,end,expected,tokens):

    ch = Client.from_env(timeout=12)

    if ch is None:
        raise RuntimeError("clickhouse_unavailable")

    spec = bm.SPECS["f4"]
    expressions = []

    for k in bm.fields(spec):

        if k in spec["numeric"]:

            expressions.append(
                f"toString(toInt64({k}))"
            )

        elif k == "bucket":

            expressions.append(
                "toString(bucket,'UTC')"
            )

        else:

            expressions.append(
                f"hex(toString({k}))"
            )

    expression = ",".join(expressions)

    invalid = " OR ".join(
        f"NOT isFinite(toFloat64({k})) "
        f"OR abs(toFloat64({k}))>{bm.MAX_INTEGER} "
        f"OR toFloat64({k})<>floor(toFloat64({k}))"
        for k in sorted(spec["numeric"])
    )

    token_array = "[" + ",".join(
        "'" + token + "'"
        for token in tokens
    ) + "]"

    cap = min(
        int(cfg["max_query_rows"]),150000
    )

    sql = f"""
        SELECT
            bucket AS bucket_utc,
            direction,scope,pool,
            local_ip,subscriber_ip,remote_ip,
            protocol,local_port,remote_port,
            input_if,output_if,
            sum(packets) AS sum_packets,
            sum(bytes) AS sum_bytes,
            sum(syn_packets) AS sum_syn_packets,
            sum(zero_port_packets)
                AS sum_zero_port_packets,
            sum(flows) AS sum_flows,
            count() AS raw_count,
            groupBitXor(
                reinterpretAsUInt64(
                    substring(h,1,8)
                )
            ) AS hash_a,
            groupBitXor(
                reinterpretAsUInt64(
                    substring(h,9,8)
                )
            ) AS hash_b,
            countIf({invalid}) AS bad,
            countIf(
                NOT has(
                    {{tokens:Array(String)}},
                    f4_batch_token
                )
            ) AS unknown_batch
        FROM (
            SELECT *,
                SHA256(
                    concatWithSeparator(
                        '|',{expression}
                    )
                ) AS h
            FROM flow_minute
            WHERE source={{source:String}}
              AND bucket >= toDateTime(
                    {{begin:String}},'UTC')
              AND bucket < toDateTime(
                    {{end:String}},'UTC')
        )
        GROUP BY
            bucket,direction,scope,pool,
            local_ip,subscriber_ip,remote_ip,
            protocol,local_port,remote_port,
            input_if,output_if
        LIMIT {{cap:UInt64}}
    """

    raw = ch.query(
        sql,
        params={
            "source":cfg["source"],
            "begin":str(begin),
            "end":str(end),
            "tokens":token_array,
            "cap":cap+1
        },
        settings={
            "max_execution_time":10
        }
    )

    if not raw or len(raw)>cap:
        raise RuntimeError("invalid_row_count")

    actual = defaultdict(lambda: [0]*6)
    rows = []
    seen = set()

    for item in raw:

        row = dict(item)

        if (
            int(row.pop("bad"))
            or int(row.pop("unknown_batch"))
        ):
            raise RuntimeError(
                "invalid_or_unknown_batch"
            )

        minute = str(row["bucket_utc"])

        metrics = [
            int(row.pop("raw_count")),
            int(row.pop("sum_flows")),
            bm.integer(row["sum_packets"]),
            bm.integer(row["sum_bytes"]),
            int(row.pop("hash_a")),
            int(row.pop("hash_b"))
        ]

        combine(actual[minute],metrics)

        row["bucket_utc"] = datetime.fromisoformat(
            minute
        )

        for k in (
            "local_port","remote_port",
            "input_if","output_if"
        ):
            row[k] = int(row[k])

        for k in (
            "packets","bytes",
            "syn_packets","zero_port_packets"
        ):
            row[k] = float(
                row.pop("sum_"+k)
            )

        key = tuple(
            row[k] for k in fr.KEYS[:-1]
        )

        if key in seen:
            raise RuntimeError("pool_key_conflict")

        seen.add(key)
        rows.append(row)

    if dict(actual) != expected:
        raise RuntimeError(
            "window_manifest_mismatch"
        )

    return fr.ordered(rows)


def verified_rows(cur,cfg,begin,end):

    started = perf_counter()

    expected,tokens,files = expected_window(
        cur,cfg,begin,end
    )

    rows = click_rows(
        cfg,begin,end,expected,tokens
    )

    print(
        "F4_BACKEND=CLICKHOUSE",
        "mode=manifest",
        f"files={files}",
        f"batches={len(tokens)}",
        f"groups={len(rows)}",
        f"seconds={perf_counter()-started:.4f}",
        "parity=PASS",
        flush=True
    )

    return rows


def read_rows(cur,cfg,begin,end):

    try:

        return verified_rows(
            cur,cfg,begin,end
        )

    except Exception as exc:

        print(
            "F4_BACKEND=MARIADB",
            "mode=fallback",
            f"reason={type(exc).__name__}:"
            f"{str(exc)[:150]}",
            flush=True
        )

        return bd._fetch(
            cur,bd.SQL_ROWS,
            (cfg["source"],begin,end),
            bd.COLUMNS,
            cfg["max_query_rows"]
        )
