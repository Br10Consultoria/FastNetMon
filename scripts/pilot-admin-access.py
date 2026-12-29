#!/usr/bin/env python3
"""Piloto de acesso do painel. --check só verifica. --apply substitui o SELECT geral de orbymon_admin."""
import argparse
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tempfile
from typing import NamedTuple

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


# Objetos internos revisados no piloto. Nunca formar SQL com nomes externos.
INTERNAL = POLICY["tables"]("""
behavior_chunks behavior_snapshots bidir_rule_state ddos_rule_state
f2_outbox f4_outbox scan_notify_state threat_c2_notify_state
""")


class State(NamedTuple):
    present: set
    private: set
    general: bool
    direct: dict
    columns: frozenset

    @property
    def catalog(self):
        return self.present & POLICY["ADMIN"]

    @property
    def reads(self):
        return {t for t, rights in self.direct.items() if "SELECT" in rights}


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


def snapshot(root):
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
    columns = frozenset(rows(root, "SELECT TABLE_NAME,COLUMN_NAME,PRIVILEGE_TYPE,IS_GRANTABLE FROM "
                             "information_schema.COLUMN_PRIVILEGES" + where, (ACCOUNT,)))
    for grant in columns:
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
    return State(present, private, bool(general), direct, columns)


def check(root, admin):
    for cur in (root, admin):
        cur.execute("START TRANSACTION READ ONLY")
    identity = rows(root, IDENTITY)[0]
    actual = rows(admin, IDENTITY)[0]
    if actual[:-1] != identity[:-1] or actual[-1] != USER + "@" + HOST:
        raise Stop("Conta ou instância do painel diferente da esperada.")
    state = snapshot(root)
    present, private, general, direct, _ = state
    print("Login, 2FA e auditoria: permissões diretas de escrita conferidas por metadados.")
    catalog, retained = state.catalog, state.reads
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
    else:
        denied = present & INTERNAL
        for name in sorted(denied):
            try:
                admin.execute(f"SELECT * FROM orbymon.`{name}` LIMIT 0")
            except Exception as exc:
                if exc.args[:1] != (1142,):
                    raise
            else:
                raise Stop(f"Leitura interna ainda disponível em {name}.")
        print(f"Leituras internas recusadas: {len(denied)}.")
    return state


def backup(changes):
    path = Path(tempfile.mkdtemp(prefix="orbyflow-admin-sql-", dir="/root")) / "restore.sql"
    with path.open("x") as out:
        os.fchmod(out.fileno(), 0o600)
        for _, inverse in reversed(changes):
            out.write(inverse + ";\n")
        out.flush()
        os.fsync(out.fileno())
    print("Reversão SQL da migração completa:", path, flush=True)


def restore(root, original, attempted):
    current = snapshot(root)
    if not current.general:
        root.execute(f"GRANT SELECT ON orbymon.* TO {ACCOUNT}")
        if not snapshot(root).general:
            raise Stop("SELECT geral não restaurado.")
    # Não remover acessos anteriores nem executar inversas de etapas não iniciadas.
    for name in sorted((current.reads - original.reads) & attempted & original.catalog):
        root.execute(f"REVOKE SELECT ON orbymon.{name} FROM {ACCOUNT}")
    if snapshot(root) != original:
        raise Stop("Acessos diferentes dos originais.")


def migrate(root, connect, expected_grants):
    # A conexão local mantém o bloqueio até sair do programa.
    if rows(root, "SELECT GET_LOCK('orbymon.pilot.admin', 0)")[0][0] != 1:
        raise Stop("Outra migração do painel em andamento.")

    def verify():
        try:
            with connect() as db, db.cursor() as admin:
                return check(root, admin)
        finally:
            root.execute("ROLLBACK")  # encerra a leitura antes de GRANT/REVOKE

    original = verify()
    if not original.general:
        print("Painel já sem SELECT geral. Nenhuma alteração.")
        return
    if original.present - original.catalog != INTERNAL or set(original.direct) - original.catalog:
        raise Stop("Objetos internos ou acessos diferentes do piloto revisado.")
    missing = original.catalog - original.reads
    if len(missing) != expected_grants:
        raise Stop("Quantidade de concessões diferente do plano revisado.")
    changes = list(POLICY["plan"]("admin", USER, original.present, {"SELECT"}, original.direct, False))
    ready = original._replace(direct={t: original.direct.get(t, set()) | {"SELECT"} for t in original.catalog})
    if len(changes) != len(missing) + 1 or changes[-1][0] != f"REVOKE SELECT ON orbymon.* FROM {ACCOUNT}":
        raise Stop("Revogação diferente do plano.")
    backup(changes)
    if snapshot(root) != original:
        raise Stop("O catálogo ou as permissões mudaram. Nada aplicado.")
    attempted = set()
    try:
        for name, (grant, _) in zip(sorted(missing), changes[:-1], strict=True):
            if grant != f"GRANT SELECT ON orbymon.{name} TO {ACCOUNT}":
                raise Stop("Concessão diferente do plano.")
            attempted.add(name)
            root.execute(grant)
        if snapshot(root) != ready:
            raise Stop("As permissões individuais não foram confirmadas.")
        root.execute(changes[-1][0])
        if verify() != ready._replace(general=False):
            raise Stop("Estado final diferente do planejado.")
    except (Exception, KeyboardInterrupt):
        print("Falha. Tentando restaurar as permissões do painel.", file=sys.stderr)
        try:
            restore(root, original, attempted)
        except Exception:
            raise Stop("Reversão não confirmada. Revise o estado e o SQL salvo antes de prosseguir.") from None
        print("Permissões anteriores restauradas.", file=sys.stderr)
        raise
    print("Painel sem SELECT geral. Valide login, 2FA, auditoria, SOC e CGNAT.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--apply", action="store_true")
    parser.add_argument("--expect-grants", type=int, help="quantidade de novos SELECT revisada no diagnóstico")
    args = parser.parse_args()
    if args.apply != (args.expect_grants is not None) or (args.expect_grants or 0) < 0:
        parser.error("Informe --expect-grants N somente e obrigatoriamente com --apply.")
    if os.geteuid() != 0:
        raise Stop("Execute como root com o Python da instalação.")
    import pymysql
    options = dict(database="orbymon", connect_timeout=5, read_timeout=15, write_timeout=10)
    password = credentials(ENV)

    def connect():
        return pymysql.connect(host=HOST, port=3306, user=USER, password=password, **options)

    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", autocommit=True,
                         **options) as root, root.cursor() as root_cur:
        if args.apply:
            migrate(root_cur, connect, args.expect_grants)
        else:
            with connect() as admin, admin.cursor() as admin_cur:
                check(root_cur, admin_cur)
            print("Diagnóstico concluído. Nenhum dado ou privilégio alterado.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("Operação interrompida. " + str(exc))
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Operação interrompida ({type(exc).__name__}, código {code}).")
