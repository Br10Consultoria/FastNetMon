"""Leitura comportamental certificada com fallback MariaDB."""

import os
import json
import time
import tempfile

from pathlib import Path

from . import scan_watch as sw
from . import behavior_watch as bw
from . import behavior_history as bh

from .clickhouse import Client

from .scan_certificate import (
    digest,
    coverage,
    minute_totals,
    TTL
)

CERT = Path("/run/orbyflow-behavior-parity/window.json")

FIELDS = sw.FIELDS + ("slice",)

GROUPS = {
    "tcp:in", "tcp:out",
    "udp:in", "udp:out"
}


def rows_digest(rows):

    return digest(sorted(
        tuple(r[k] for k in FIELDS)
        for r in rows
    ))


def context(cfg, nets, begin, end,
            ports, tcp, udp):

    return digest([
        cfg["source"],
        cfg["observation_ifindexes"],
        [(str(n), label) for n, label in nets],
        str(begin),
        str(end),
        ports,
        tcp,
        udp,
        bw.MAX_ROWS,
        bw.MAX_SIGNALS,
        bh.MAX_ROWS
    ])


def invalidate():

    CERT.unlink(missing_ok=True)


def publish(cur, cfg, nets, begin, end,
            ports, tcp, udp, hashes):

    try:

        if (end-begin).total_seconds() != 3600:
            raise RuntimeError("partial_hour")

        files = coverage(cur, begin, end)

        totals = minute_totals(cur, begin, end)

        if len(totals) != 60:
            raise RuntimeError("incomplete_minutes")

        if sum(r[1] for r in totals) <= 0:
            raise RuntimeError("empty_collection")

        if set(hashes) != GROUPS:
            raise RuntimeError("incomplete_comparison")

        record = dict(
            version=1,
            issued=time.time(),
            begin=str(begin),
            end=str(end),
            context=context(
                cfg, nets, begin, end,
                ports, tcp, udp
            ),
            hashes=hashes,
            totals=totals
        )

        fd,path = tempfile.mkstemp(
            prefix=".certificate-",
            dir=CERT.parent
        )

        try:

            with os.fdopen(fd,"w") as f:
                json.dump(record,f)

            os.replace(path,CERT)

        finally:
            Path(path).unlink(missing_ok=True)

        print(
            "BEHAVIOR_CERT=PASS",
            f"files={files}",
            f"begin={begin}",
            f"end={end}",
            flush=True
        )

    except Exception as exc:

        invalidate()

        print(
            "BEHAVIOR_CERT=SKIP",
            f"reason={str(exc)[:100]}",
            flush=True
        )


def certified_window(cur,cfg,nets,begin,end,
                     ports,tcp,udp):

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

        if cert["context"] != context(
            cfg,nets,begin,end,ports,tcp,udp
        ):
            raise RuntimeError("configuration_changed")

        files = coverage(cur,begin,end)

        if minute_totals(cur,begin,end) != cert["totals"]:
            raise RuntimeError("changed_totals")

        ch = Client.from_env(timeout=8)

        if ch is None:
            raise RuntimeError("clickhouse_unavailable")

        from .behavior_shadow import ch_rows

        result = {}

        for proto in ("tcp","udp"):
            for direction in ("in","out"):

                rows = ch_rows(
                    ch,cfg,nets,begin,end,
                    direction,proto,ports[proto],
                    max_seconds=5
                )

                key = proto + ":" + direction

                if rows_digest(rows) != cert["hashes"][key]:
                    raise RuntimeError("row_digest_changed")

                result[key] = rows

        print(
            "BEHAVIOR_BACKEND=CLICKHOUSE",
            "mode=certified",
            f"files={files}",
            f"groups={sum(map(len,result.values()))}",
            "parity=PASS",
            flush=True
        )

        return result

    except Exception as exc:

        print(
            "BEHAVIOR_BACKEND=MARIADB",
            "mode=fallback",
            f"reason={str(exc)[:100]}",
            flush=True
        )

        return None
