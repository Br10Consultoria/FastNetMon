#!/usr/bin/env python3
"""Preflight + OPT-IN online index for OrbyFlow hourly behavior queries.

Default: read-only. --apply requires --confirm-live-ddl and a separate
operator action, never invoked by update-fleet-safe.sh.
No index removal, restart, purge, table rebuild or timer manipulation.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil

DB_NAME = "orbymon"
TABLE = "orby_ip_pairs_minute"
INDEX = "ix_pairs_soc_proto_port_time"
COLUMNS = ("source", "netflow_direction", "protocol", "dst_port", "bucket_utc")
DATA_DIRECTORY = "/var/lib/mysql"
GIB = 1024**3
MIN_FREE_GIB = 32


def inspect(cur, free_bytes):
    """Return status and prerequisites without issuing any write."""
    cur.execute("SELECT VERSION()")
    version = str(cur.fetchone()[0])
    match = re.match(r"^(\d+)\.(\d+)\.", version)
    if not match or "mariadb" not in version.lower() or (
            tuple(int(x) for x in match.groups()) < (10, 6)):
        raise RuntimeError("Exige MariaDB >= 10.6; encontrado %s" % version)

    cur.execute(
        "SELECT ENGINE,TABLE_ROWS,DATA_LENGTH,INDEX_LENGTH FROM "
        "information_schema.TABLES WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s",
        (DB_NAME, TABLE))
    table = cur.fetchone()
    if not table or str(table[0]).upper() != "INNODB":
        raise RuntimeError("Tabela InnoDB esperada nao encontrada")
    _engine, approximate_rows, data_bytes, index_bytes = table
    data_bytes, index_bytes = int(data_bytes or 0), int(index_bytes or 0)
    if not data_bytes:
        raise RuntimeError("Tamanho da tabela nao informado; revisar manualmente")
    cur.execute(
        "SELECT INDEX_NAME,SEQ_IN_INDEX,COLUMN_NAME,SUB_PART "
        "FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=%s "
        "AND TABLE_NAME=%s ORDER BY INDEX_NAME,SEQ_IN_INDEX",
        (DB_NAME, TABLE))
    indexes = {}
    for name, position, col, prefix_size in cur.fetchall():
        indexes.setdefault(name, []).append((int(position), col, prefix_size))
    index_cols = {
        name: tuple(col for _, col, _ in values)
        for name, values in indexes.items()
    }
    index_ok = (INDEX in index_cols and index_cols[INDEX] == COLUMNS
                and all(prefix_size is None for _, _, prefix_size in indexes[INDEX]))
    if INDEX in indexes and not index_ok:
        raise RuntimeError("Indice ja existe com definicao diferente: %s" % INDEX)
    equivalent = next(
        (name for name, values in index_cols.items()
         if values[:len(COLUMNS)] == COLUMNS
         and all(prefix_size is None
                 for _, _, prefix_size in indexes[name][:len(COLUMNS)])),
        None)
    if equivalent and not index_ok:
        raise RuntimeError(
            "Indice equivalente %s ja existe; evitar redundancia" % equivalent)
    table_bytes = data_bytes + index_bytes
    # O indice secundario tem custo de build e armazena a PK do InnoDB.
    # Reserva conservadora sem prometer tamanho ou lock-zero.
    required_free = max(MIN_FREE_GIB * GIB, table_bytes * 2 + 8 * GIB)
    return {
        "version": version,
        "rows_estimate": int(approximate_rows or 0),
        "data_gib": round(data_bytes / GIB, 2),
        "existing_indexes_gib": round(index_bytes / GIB, 2),
        "free_gib": round(free_bytes / GIB, 2),
        "required_free_gib": round(required_free / GIB, 2),
        "space_ok": free_bytes >= required_free,
        "index_present": index_ok,
    }


def _busy_ddl(cur):
    cur.execute("SHOW FULL PROCESSLIST")
    cols = [d[0].lower() for d in cur.description]
    if "info" not in cols:
        raise RuntimeError("Nao foi possivel inspecionar DDL concorrente")
    info_pos = cols.index("info")
    return [
        str(row[info_pos])[:250] for row in cur.fetchall()
        if row[info_pos] is not None
        and re.search(r"\b(alter\s+table|create\s+index|drop\s+index)\b",
                      str(row[info_pos]), re.I)
        and TABLE.lower() in str(row[info_pos]).lower()
    ]


def apply(cur, status):
    """The sole mutating entry point, after all dry-run gates."""
    if status["index_present"]:
        return "Indice ja existe; nenhuma alteracao executada."
    if not status["space_ok"]:
        raise RuntimeError(
            "Espaco insuficiente para reserva conservadora; DDL nao iniciado")
    if _busy_ddl(cur):
        raise RuntimeError("Outra alteracao DDL na tabela; DDL nao iniciado")
    cur.execute("SET SESSION lock_wait_timeout=10")
    ddl = (
        "ALTER TABLE " + TABLE +
        " ADD INDEX " + INDEX + " (" + ",".join(COLUMNS) + ")"
        ", ALGORITHM=INPLACE, LOCK=NONE"
    )
    # InnoDB pode usar I/O relevante e espera breve de metadata locks.
    # A falha da DDL nao autoriza apagar indices ou reiniciar servicos.
    cur.execute(ddl)
    return "DDL online solicitada; confirmar indice e EXPLAIN antes de prosseguir."


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="Somente leitura, padrao.")
    parser.add_argument("--apply", action="store_true",
                        help="Criar indice com ALGORITHM=INPLACE LOCK=NONE.")
    parser.add_argument("--confirm-live-ddl", action="store_true",
                        help="Confirmacao explicita da operacao de indice no banco real.")
    args = parser.parse_args(argv)
    if args.check and args.apply:
        parser.error("Escolha somente --check ou --apply")
    if args.confirm_live_ddl and not args.apply:
        parser.error("--confirm-live-ddl exige --apply")
    if args.apply and not args.confirm_live_ddl:
        parser.error("--apply exige --confirm-live-ddl")
    if os.geteuid() != 0:
        parser.error("Executar via sudo/root (somente socket MariaDB local)")
    from pymysql import connect
    conn = connect(
        unix_socket="/run/mysqld/mysqld.sock",
        user="root", database=DB_NAME,
        autocommit=True, connect_timeout=5,
        read_timeout=3600 if args.apply else 15,
        write_timeout=3600 if args.apply else 15,
    )
    try:
        with conn.cursor() as cur:
            status = inspect(cur, shutil.disk_usage(DATA_DIRECTORY).free)
            print("ORBYFLOW | PREFLIGHT INDICE SOC |", status)
            if args.apply:
                print("OPERACAO OPT-IN: indexacao online pode consumir CPU, "
                      "I/O e bloquear metadados brevemente; preferir janela de baixo trafego.",
                      flush=True)
                print(apply(cur, status), flush=True)
                if not status["index_present"]:
                    after = inspect(cur, shutil.disk_usage(DATA_DIRECTORY).free)
                    if not after["index_present"]:
                        raise RuntimeError("DDL retornou sem indice esperado; investigar")
                    print("Indice confirmado:", INDEX, flush=True)
            else:
                print("Somente leitura; nenhuma alteracao executada.", flush=True)
                if not status["space_ok"]:
                    print("AVISO: espaco insuficiente para --apply; nao executar.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
