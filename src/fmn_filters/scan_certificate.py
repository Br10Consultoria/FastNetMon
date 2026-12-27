"""Certificacao temporaria da leitura TCP."""

import os
import json
import time
import hashlib
import tempfile

from pathlib import Path
from datetime import timedelta, timezone
from zoneinfo import ZoneInfo

from . import scan_watch as sw
from .scan_backend import read_click
from .clickhouse import Sink

CERT = Path("/run/orbyflow-scan-parity/window.json")
ROOT = Path("/var/lib/orbymon/flows/huawei")
TTL = 240


def digest(value):

    data = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(data).hexdigest()


def rows_digest(rows):

    keys = sorted(
        tuple(r[k] for k in sw.FIELDS)
        for r in rows
    )

    return digest(keys)


def context(cfg, nets, begin, end,
            audit_rules, policy):

    return digest([
        cfg["source"],
        cfg["observation_ifindexes"],
        [(str(n), label) for n, label in nets],
        str(begin),
        str(end),
        audit_rules,
        policy,
        sw.RISK_PORTS,
        sw.MAX_ROWS
    ])


def minute_totals(cur, begin, end):

    cur.execute("""
        SET STATEMENT max_statement_time=8 FOR
        SELECT bucket_utc,
               SUM(flow_records),
               SUM(total_packets),
               SUM(total_bytes)
        FROM orby_ip_pairs_minute
        WHERE source='huawei'
          AND bucket_utc >= %s
          AND bucket_utc < %s
        GROUP BY bucket_utc
        ORDER BY bucket_utc
    """, (begin, end))

    return [
        [str(at), int(n), float(p), float(b)]
        for at,n,p,b in cur.fetchall()
    ]


def coverage(cur, begin, end):

    zone = ZoneInfo("America/Bahia")

    # Margens conservadoras para os arquivos
    # anteriores e posteriores a janela.
    start = begin - timedelta(minutes=5)
    stop = end + timedelta(minutes=2)

    expected = []

    while start < stop:

        local = start.replace(
            tzinfo=timezone.utc
        ).astimezone(zone)

        expected.append(
            local.strftime("nfcapd.%Y%m%d%H%M%S")
        )

        start += timedelta(seconds=30)

    cur.execute("""
        SELECT
            c.file_name,
            c.file_size,
            c.file_mtime_ns,
            o.token,
            o.state,
            o.delivery_version
        FROM orby_ip_ingested_files c
        JOIN orby_f2_outbox o
          ON o.source=c.source
         AND o.file_name=c.file_name
        WHERE c.source='huawei'
          AND c.file_name BETWEEN %s AND %s
    """, (expected[0], expected[-1]))

    saved = {
        r[0]: r[1:]
        for r in cur.fetchall()
    }

    for name in expected:

        if name not in saved:
            raise RuntimeError("checkpoint_missing")

        size, mtime, token, state, version = saved[name]

        path = ROOT / name

        if not path.is_file() or path.is_symlink():
            raise RuntimeError("file_missing")

        st = path.stat()

        if (
            st.st_size != int(size)
            or st.st_mtime_ns != int(mtime)
        ):
            raise RuntimeError("file_changed")

        wanted = "pairs:" + Sink.token(
            "huawei", name,
            st.st_size, st.st_mtime_ns
        )

        if (
            token != wanted
            or state != "delivered"
            or int(version) != 2
        ):
            raise RuntimeError("delivery_unconfirmed")

    return len(expected)


def publish(cfg, nets, begin, end,
            audit_rules, policy, hashes, totals):

    if len(totals) != sw.WINDOW:
        print("SCAN_CERT=SKIP reason=incomplete_minutes")
        return

    if set(hashes) != {"in", "out"}:
        raise RuntimeError("Certificacao incompleta")

    record = dict(
        version=1,
        issued=time.time(),
        begin=str(begin),
        end=str(end),
        context=context(
            cfg, nets, begin, end,
            audit_rules, policy
        ),
        hashes=hashes,
        totals=totals
    )

    fd, path = tempfile.mkstemp(
        prefix=".certificate-",
        dir=CERT.parent
    )

    try:

        with os.fdopen(fd, "w") as f:
            json.dump(record, f)

        os.replace(path, CERT)

    finally:
        Path(path).unlink(missing_ok=True)

    print(
        "SCAN_CERT=PASS",
        f"begin={begin}",
        f"end={end}",
        flush=True
    )


def certified_window(cur, cfg, nets, begin, end,
                     audit_rules, policy):

    try:

        cert = json.loads(CERT.read_text())

        if cert["version"] != 1:
            raise RuntimeError("certificate_version")

        age = time.time() - float(cert["issued"])

        if not 0 <= age <= TTL:
            raise RuntimeError("certificate_expired")

        if (
            cert["begin"] != str(begin)
            or cert["end"] != str(end)
        ):
            raise RuntimeError("different_window")

        expected_context = context(
            cfg, nets, begin, end,
            audit_rules, policy
        )

        if cert["context"] != expected_context:
            raise RuntimeError("configuration_changed")

        files = coverage(cur, begin, end)

        totals = minute_totals(cur, begin, end)

        if totals != cert["totals"]:
            raise RuntimeError("late_data_or_changed_totals")

        result = {}

        for direction in ("in", "out"):

            ports = [
                r["port"]
                for r in audit_rules
                if r["enabled"]
                and r["direction"] in (
                    direction, "both"
                )
            ]

            rows = read_click(
                cfg, nets, begin, end,
                direction, ports, policy
            )

            if rows_digest(rows) != cert["hashes"][direction]:
                raise RuntimeError("row_digest_changed")

            result[direction] = rows

        print(
            "SCAN_BACKEND=CLICKHOUSE",
            "mode=certified",
            f"files={files}",
            f"groups={sum(map(len,result.values()))}",
            "parity=PASS",
            flush=True
        )

        return result

    except Exception as exc:

        print(
            "SCAN_BACKEND=MARIADB",
            "mode=fallback",
            f"reason={str(exc)[:100]}",
            flush=True
        )

        return None
