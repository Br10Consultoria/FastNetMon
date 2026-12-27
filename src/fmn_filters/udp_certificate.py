"""Leitura UDP certificada, com fallback MariaDB."""

import os
import json
import time
import tempfile

from pathlib import Path

from . import scan_watch as sw
from . import udp_watch as uw
from .clickhouse import Client

from .scan_certificate import (
    digest,
    rows_digest,
    coverage,
    minute_totals,
    TTL
)

CERT = Path("/run/orbyflow-udp-parity/window.json")


def context(cfg, nets, begin, end, policy):

    return digest([
        cfg["source"],
        cfg["observation_ifindexes"],
        [(str(n), label) for n, label in nets],
        str(begin),
        str(end),
        policy,
        uw.MAX_ROWS,
        sw.WINDOW
    ])


def invalidate():

    CERT.unlink(missing_ok=True)


def publish(cur, cfg, nets, begin, end,
            policy, hashes):

    try:

        files = coverage(cur, begin, end)
        totals = minute_totals(cur, begin, end)

        if len(totals) != sw.WINDOW:
            raise RuntimeError("incomplete_minutes")

        if sum(r[1] for r in totals) <= 0:
            raise RuntimeError("empty_collection")

        if set(hashes) != {"in", "out"}:
            raise RuntimeError("incomplete_comparison")

        record = dict(
            version=1,
            issued=time.time(),
            begin=str(begin),
            end=str(end),
            context=context(
                cfg, nets, begin, end, policy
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
            "UDP_CERT=PASS",
            f"files={files}",
            f"begin={begin}",
            f"end={end}",
            flush=True
        )

    except Exception as exc:

        invalidate()

        print(
            "UDP_CERT=SKIP",
            f"error={type(exc).__name__}",
            f"reason={str(exc)[:100]}",
            flush=True
        )


def certified_window(cur, cfg, nets, begin, end,
                     policy):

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
            cfg, nets, begin, end, policy
        ):
            raise RuntimeError("configuration_changed")

        files = coverage(cur, begin, end)

        if minute_totals(cur, begin, end) != cert["totals"]:
            raise RuntimeError("changed_totals")

        ch = Client.from_env(timeout=10)

        if ch is None:
            raise RuntimeError("clickhouse_unavailable")

        from .udp_shadow import clickhouse_rows

        result = {}

        for direction in ("in", "out"):

            rows = clickhouse_rows(
                ch, cfg, nets, begin, end,
                direction, policy,
                max_seconds=8
            )

            if rows_digest(rows) != cert["hashes"][direction]:
                raise RuntimeError("row_digest_changed")

            result[direction] = rows

        print(
            "UDP_BACKEND=CLICKHOUSE",
            "mode=certified",
            f"files={files}",
            f"groups={sum(map(len,result.values()))}",
            "parity=PASS",
            flush=True
        )

        return result

    except Exception as exc:

        print(
            "UDP_BACKEND=MARIADB",
            "mode=fallback",
            f"error={type(exc).__name__}",
            f"reason={str(exc)[:100]}",
            flush=True
        )

        return None
