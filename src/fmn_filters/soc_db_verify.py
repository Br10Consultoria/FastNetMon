"""Valida que a conexao real do pipeline enxerga o schema SOC.

Somente SELECT. Usar com o EnvironmentFile do serviço orbymon.
Nao imprime credenciais; nao cria tabelas nem altera grants.
"""
from __future__ import annotations

import os

REQUIRED = (
    "orby_soc_cases", "orby_soc_case_observations", "orby_soc_case_decisions"
)


def verify(cur):
    cur.execute("SELECT DATABASE(), @@hostname, @@port, CURRENT_USER()")
    database, server, port, user = cur.fetchone()
    if not database:
        raise RuntimeError("MariaDB sem banco selecionado")
    cur.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema=%s AND table_name IN (%s,%s,%s)",
        (database,) + REQUIRED,
    )
    present = {row[0] for row in cur.fetchall()}
    missing = tuple(t for t in REQUIRED if t not in present)
    return dict(database=database, server=server, port=port, user=user,
                missing=missing)


def main():
    from .mysql_sink import connection_from_env

    db = connection_from_env(read_timeout=10)
    try:
        with db.cursor() as cur:
            result = verify(cur)
    finally:
        db.close()
    print("SOC MariaDB pipeline: configured_host=%s configured_port=%s "
          "server=%s server_port=%s database=%s user=%s" %
          (os.environ.get("ORBYMON_DB_HOST", "?"),
           os.environ.get("ORBYMON_DB_PORT", "3306"),
           result["server"], result["port"],
           result["database"], result["user"]), flush=True)
    if result["missing"]:
        print("ERRO: tabelas SOC ausentes para a conexao REAL do pipeline: %s" %
              ", ".join(result["missing"]), flush=True)
        print("Verifique MariaDB local via socket versus host/porta TCP do pipeline. "
              "Nao sincronizar casos antes de aplicar a migracao no banco correto.",
              flush=True)
        raise SystemExit(2)
    print("[OK] Tres tabelas SOC visiveis no banco real do pipeline.", flush=True)


if __name__ == "__main__":
    main()
