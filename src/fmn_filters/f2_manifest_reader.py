"""Certificacao F2 sem leitura do detalhado MariaDB."""

import json
import re

from datetime import datetime,timedelta,timezone
from zoneinfo import ZoneInfo

from . import batch_manifest as bm
from .scan_certificate import coverage
from .clickhouse import Client,Sink


def expected_window(cur,begin,end):

    if not timedelta(0)<end-begin<=timedelta(hours=24):
        raise ValueError("invalid_window")

    files = coverage(cur,begin,end)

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
        FROM orby_ip_ingested_files c
        LEFT JOIN orby_f2_outbox o
          ON o.source=c.source
         AND o.file_name=c.file_name
        WHERE c.source='huawei'
          AND c.ingested_at >= %s
    """,(begin-timedelta(minutes=6),))

    expected = {}
    confirmed = set()
    minutes = set()

    for record in cur.fetchall():

        (
            name,size,mtime,token,state,
            version,count,manifest,verified
        ) = record

        if manifest is None:
            raise RuntimeError("missing_manifest")

        data = json.loads(manifest)

        for minute,v in data.items():

            if (
                len(v)!=6
                or any(type(n) is not int for n in v)
            ):
                raise RuntimeError("invalid_manifest")

        if sum(v[0] for v in data.values())!=int(count):
            raise RuntimeError("manifest_count_mismatch")

        wanted = "pairs:" + Sink.token(
            "huawei",name,int(size),int(mtime)
        )

        valid = (
            token==wanted
            and state=="delivered"
            and int(version)==2
            and verified is not None
        )

        if valid:
            confirmed.add(name)

        for minute,v in data.items():

            if not str(begin)<=minute<str(end):
                continue

            if not valid:
                raise RuntimeError("unverified_batch")

            if not re.fullmatch(
                r"pairs:huawei:nfcapd\.[0-9]{14}:[0-9]+:[0-9]+",
                token
            ):
                raise RuntimeError("invalid_token")

            key = (minute,token)

            if key in expected:
                raise RuntimeError("duplicate_manifest")

            expected[key] = v
            minutes.add(minute)

    zone = ZoneInfo("America/Bahia")

    at = begin-timedelta(minutes=5)

    while at<end+timedelta(minutes=2):

        name = at.replace(
            tzinfo=timezone.utc
        ).astimezone(zone).strftime(
            "nfcapd.%Y%m%d%H%M%S"
        )

        if name not in confirmed:
            raise RuntimeError(
                "unconfirmed_manifest:"+name
            )

        at += timedelta(seconds=30)

    required = int(
        (end-begin).total_seconds()//60
    )

    if len(minutes)!=required:
        raise RuntimeError("incomplete_minutes")

    if not expected or len(expected)>100000:
        raise RuntimeError("invalid_manifest_size")

    return expected,files


def verify_click(begin,end,expected,env):

    ch = Client.from_env(env=env,timeout=12)

    if ch is None:
        raise RuntimeError("clickhouse_unavailable")

    spec = bm.SPECS["f2"]
    expressions = []

    for k in bm.fields(spec):

        if k in spec["numeric"]:
            expressions.append(
                f"toString(toInt64({k}))"
            )

        elif k==spec["bucket"]:
            expressions.append(
                f"toString({k},'UTC')"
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

    sql = f"""
        SELECT
            toString(bucket_utc,'UTC') AS minute,
            f2_batch_token AS token,
            count() AS n,
            sum(toInt64(flow_records)) AS m1,
            sum(toInt64(total_packets)) AS m2,
            sum(toInt64(total_bytes)) AS m3,
            groupBitXor(
                reinterpretAsUInt64(
                    substring(h,1,8)
                )
            ) AS a,
            groupBitXor(
                reinterpretAsUInt64(
                    substring(h,9,8)
                )
            ) AS b,
            countIf({invalid}) AS bad
        FROM (
            SELECT *,
                SHA256(
                    concatWithSeparator(
                        '|',{expression}
                    )
                ) AS h
            FROM orby_ip_pairs_minute
            WHERE source='huawei'
              AND bucket_utc>=toDateTime(
                  {{begin:String}},'UTC')
              AND bucket_utc<toDateTime(
                  {{end:String}},'UTC')
        )
        GROUP BY minute,token
        LIMIT 100001
    """

    raw = ch.query(
        sql,
        params={
            "begin":str(begin),
            "end":str(end)
        },
        settings={
            "max_execution_time":8,
            "max_threads":3
        }
    )

    if len(raw)>100000:
        raise RuntimeError("result_limit")

    actual = {}

    for r in raw:

        if int(r["bad"]):
            raise RuntimeError("invalid_metrics")

        key = (r["minute"],r["token"])

        if key in actual:
            raise RuntimeError("duplicate_result")

        actual[key] = [
            int(r[k])
            for k in ("n","m1","m2","m3","a","b")
        ]

    if actual!=expected:
        raise RuntimeError("manifest_mismatch")

    return len(actual)


def verify(cur,begin,end,env):

    expected,files = expected_window(
        cur,begin,end
    )

    verify_click(begin,end,expected,env)

    current,current_files = expected_window(
        cur,begin,end
    )

    if current!=expected or current_files!=files:
        raise RuntimeError("late_data")

    return expected,files
