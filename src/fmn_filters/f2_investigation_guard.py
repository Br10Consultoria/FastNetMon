"""Selecao conservadora do backend para investigacoes F2."""

import logging
import os
import shlex

from datetime import timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from .clickhouse import Client

LOG = logging.getLogger(__name__)


def reader_env():

    folder = os.environ["CREDENTIALS_DIRECTORY"]

    path = Path(folder) / "orbyflow-f2-reader.env"

    env = {}

    for line in path.read_text().splitlines():

        line = line.strip()

        if not line or line.startswith("#"):
            continue

        key, sep, value = line.partition("=")

        if sep and key.startswith("ORBYMON_CH_"):

            parts = shlex.split(value)

            if len(parts) > 1:
                raise ValueError("Configuracao CH invalida")

            env[key] = parts[0] if parts else ""

    if not env.get("ORBYMON_CH_URL"):
        raise RuntimeError("Credencial CH indisponivel")

    return env


class CursorAdapter:

    def __init__(self, q):
        self.q = q
        self.rows = ()

    def execute(self, sql, args=()):

        sql = sql.strip()

        if sql.startswith("SET STATEMENT"):
            sql = sql.split(" FOR ", 1)[1]

        self.rows = self.q(
            "SET STATEMENT max_statement_time=4 FOR "
            + sql,
            args
        )

    def fetchall(self):
        return self.rows


def verify(q,begin,end,env):

    from .f2_manifest_reader import verify as certify

    return certify(
        CursorAdapter(q),begin,end,env
    )


def guarded(q,begin,end):

    import re

    if os.environ.get(
        "ORBYMON_F2_INVESTIGATION_BACKEND"
    )!="auto":
        return q

    if not timedelta(hours=2)<=end-begin<=timedelta(hours=24):
        return q

    env = None
    expected = None
    files = 0
    disabled = False

    def execute(sql,args=()):

        nonlocal env,expected,files,disabled

        if disabled or "orby_ip_pairs_minute" not in sql:
            return q(sql,args)

        # Metadados consolidados no MariaDB podem
        # ter semantica diferente do lote original.

        if re.search(
            r"\b(?:src|dst)_(?:asn(?:_name)?|country|prefix|latitude|longitude)\b",
            sql
        ):
            return q(sql,args)

        try:

            if expected is None:

                env = reader_env()

                expected,files = verify(
                    q,begin,end,env
                )

            from .f2_investigation_reader import read
            from .f2_manifest_reader import expected_window

            rows = read(sql,args,env=env)

            current,current_files = expected_window(
                CursorAdapter(q),begin,end
            )

            if current!=expected or current_files!=files:
                raise RuntimeError("late_data")

            LOG.info(
                "F2_INVESTIGATION=CLICKHOUSE "
                "mode=manifest files=%d rows=%d",
                files,len(rows)
            )

            return rows

        except Exception as exc:

            disabled = True

            LOG.warning(
                "F2_INVESTIGATION=MARIADB "
                "fallback=%s",
                type(exc).__name__
            )

            return q(sql,args)

    return execute
