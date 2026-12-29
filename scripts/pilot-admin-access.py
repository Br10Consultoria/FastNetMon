#!/usr/bin/env python3
"""Diagnóstico somente leitura dos privilégios do painel administrativo do piloto."""
import argparse
import os
from pathlib import Path
import re
import runpy
import stat
import sys

POLICY = runpy.run_path(str(Path(__file__).with_name("db-access.py")))
ENV = Path("/etc/orbymon/admin.env")
USER = "orbymon_admin"
HOST = "127.0.0.1"
ACCOUNT = f"'{USER}'@'{HOST}'"
IDENTITY = "SELECT @@hostname,@@port,@@server_id,@@datadir,CURRENT_USER()"
AUTH_WRITES = {
    "orby_admin_users": {"INSERT", "UPDATE", "DELETE"},
    "orby_admin_login_fail": {"INSERT", "DELETE"},
    "orby_admin_audit": {"INSERT"},
}
REQUIRED = set(AUTH_WRITES) | {"orby_health", "orby_filter_rules", "orby_attack_events"}
PRIVATE = {"orby_cgnat_private_windows", "orby_cgnat_port_destinations", "orby_netmap_versions"}


class Stop(Exception):
    pass


def credentials(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o027:
            raise Stop("Confira proprietário e permissões de admin.env.")
        values = {}
        for line in source:
            if not line.strip().startswith("ORBYMON_ADMIN_DB_"):
                continue
            match = re.fullmatch(r"ORBYMON_ADMIN_DB_(\w+)='([^']*)'", line.strip())
            if not match or match[1] in values:
                raise Stop("Configuração de banco ambígua em admin.env.")
            values[match[1]] = match[2]
    password = values.pop("PASSWORD", "")
    if (values.pop("PORT", "3306") != "3306" or values != {"HOST": HOST, "NAME": "orbymon", "USER": USER}
            or not re.fullmatch("[a-f0-9]{48}", password)):
        raise Stop("Conta ou conexão diferente do perfil local do instalador.")
    return password


def rows(cur, sql, args=()):
    cur.execute(sql, args)
    return cur.fetchall()


def check(root, admin):
    for cur in (root, admin):
        cur.execute("START TRANSACTION READ ONLY")
    identity = rows(root, IDENTITY)[0]
    actual = rows(admin, IDENTITY)[0]
    if actual[:-1] != identity[:-1] or actual[-1] != USER + "@" + HOST:
        raise Stop("Conta ou instância do painel diferente da esperada.")
    if rows(root, "SELECT 1 FROM mysql.roles_mapping WHERE User=%s AND Host=%s", (USER, HOST)):
        raise Stop("Há papéis adicionais. Revisar privilégios efetivos.")
    if rows(root, "SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=%s AND PRIVILEGE_TYPE<>'USAGE'", (ACCOUNT,)):
        raise Stop("Há privilégios globais. Revisar antes da migração.")
    where = " WHERE GRANTEE=%s AND TABLE_SCHEMA='orbymon'"
    general = rows(root, "SELECT PRIVILEGE_TYPE,IS_GRANTABLE FROM information_schema.SCHEMA_PRIVILEGES" + where, (ACCOUNT,))
    if general and list(general) != [("SELECT", "NO")]:
        raise Stop("Acesso geral diferente do SELECT esperado.")
    direct = {}
    for table, right, grantable in rows(root, "SELECT TABLE_NAME,PRIVILEGE_TYPE,IS_GRANTABLE FROM "
                                        "information_schema.TABLE_PRIVILEGES" + where, (ACCOUNT,)):
        if grantable != "NO" or right not in {"SELECT", "INSERT", "UPDATE", "DELETE"}:
            raise Stop("Privilégio de tabela inesperado.")
        direct.setdefault(table, set()).add(right)
    for grant in rows(root, "SELECT TABLE_NAME,COLUMN_NAME,PRIVILEGE_TYPE,IS_GRANTABLE FROM "
                      "information_schema.COLUMN_PRIVILEGES" + where, (ACCOUNT,)):
        if grant != ("orby_reputation_sources", "last_ok", "UPDATE", "NO"):
            raise Stop("Privilégio por coluna fora do perfil esperado.")
    tables = rows(root, "SELECT TABLE_SCHEMA,TABLE_NAME FROM information_schema.TABLES "
                  "WHERE TABLE_SCHEMA IN ('orbymon','orbymon_private')")
    present = {t for schema, t in tables if schema == "orbymon"}
    private = {t for schema, t in tables if schema == "orbymon_private" and t in PRIVATE}
    if not REQUIRED <= present:
        raise Stop("Faltam tabelas essenciais do painel.")
    for table, rights in AUTH_WRITES.items():
        if direct.get(table, set()) - {"SELECT"} != rights:
            raise Stop(f"Revisar privilégios diretos de escrita em {table}.")
    print("Login, 2FA e auditoria: permissões diretas de escrita conferidas por metadados.")
    catalog = present & POLICY["ADMIN"]
    retained = {name for name in present if "SELECT" in direct.get(name, set())}
    if retained - catalog:
        raise Stop("Há leituras diretas fora do catálogo. Revisar antes da migração.")
    if not general and catalog - retained:
        raise Stop("Sem SELECT geral e com leituras individuais faltando.")
    for schema, names in (("orbymon", catalog), ("orbymon_private", private)):
        for name in sorted(names):
            # Somente nomes das listas fixas, sem buscar registros.
            admin.execute(f"SELECT * FROM {schema}.`{name}` LIMIT 0")
    print(f"Leitura verificada: {len(catalog)} objetos do painel e {len(private)} privados de CGNAT/NETMAP.")
    print(f"SELECT geral em orbymon: {'sim' if general else 'não'}. Leituras diretas: {len(retained)}.")
    if general:
        changes = list(POLICY["plan"]("admin", USER, present, {"SELECT"}, direct, False))
        print(f"Plano do painel: {len(changes)-1} concessões SELECT e 1 revogação geral.")
        excluded = present - catalog
        print(f"Objetos que perderiam leitura geral: {len(excluded)}.")
        for name in sorted(excluded):
            print("  " + (name if re.fullmatch("orby_[a-z0-9_]{1,59}", name) else "identificador omitido"))
    print("Diagnóstico concluído. Nenhum dado ou privilégio alterado.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", required=True)
    parser.parse_args()
    if os.geteuid() != 0:
        raise Stop("Execute como root com o Python da instalação.")
    import pymysql
    options = dict(database="orbymon", connect_timeout=5, read_timeout=15, write_timeout=10)
    password = credentials(ENV)
    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", **options) as root, \
         pymysql.connect(host=HOST, port=3306, user=USER, password=password, **options) as admin, \
         root.cursor() as root_cur, admin.cursor() as admin_cur:
        check(root_cur, admin_cur)


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("Diagnóstico interrompido. " + str(exc))
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Diagnóstico interrompido ({type(exc).__name__}, código {code}).")
