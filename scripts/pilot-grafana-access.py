#!/usr/bin/env python3
"""Piloto MariaDB do Grafana. Por padrão só verifica. Não altera outras contas."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tempfile

policy = runpy.run_path(str(Path(__file__).with_name("db-access.py")))
USER = "orbymon_grafana"
HOST = "127.0.0.1"
ACCOUNT = f"'{USER}'@'{HOST}'"
ENV = Path("/etc/orbymon/grafana.env")
BOARDS = Path("/var/lib/grafana/dashboards/orbymon")
SENSITIVE = {"orby_admin_users", "orby_admin_login_fail", "orby_admin_audit"}
REQUIRED = SENSITIVE | {"orby_ip_pairs_minute", "orby_attack_events", "orby_filter_rules"}
IDENTITY = "SELECT @@hostname,@@port,@@server_id,@@datadir,CURRENT_USER()"


class Stop(Exception):
    pass


def rows(cur, sql, args=()):
    cur.execute(sql, args)
    return cur.fetchall()


def state(cur):
    present = {r[0] for r in rows(cur, "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon'")}
    if not REQUIRED <= present:
        raise Stop("Schema incompleto ou instância incorreta.")
    if rows(cur, "SELECT 1 FROM mysql.roles_mapping WHERE User=%s AND Host=%s", (USER, HOST)):
        raise Stop("A conta tem papéis adicionais. Revisar antes de migrar.")
    if rows(cur, "SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=%s AND PRIVILEGE_TYPE<>'USAGE'", (ACCOUNT,)):
        raise Stop("A conta tem privilégios globais.")
    where = " WHERE GRANTEE=%s AND TABLE_SCHEMA='orbymon'"
    if rows(cur, "SELECT 1 FROM information_schema.COLUMN_PRIVILEGES" + where, (ACCOUNT,)):
        raise Stop("A conta tem acessos por coluna.")
    schema = rows(cur, "SELECT PRIVILEGE_TYPE,IS_GRANTABLE FROM information_schema.SCHEMA_PRIVILEGES" + where, (ACCOUNT,))
    if schema and list(schema) != [("SELECT", "NO")]:
        raise Stop("Privilégios de esquema diferentes do SELECT esperado.")
    direct = {}
    for table, privilege, grantable in rows(cur, "SELECT TABLE_NAME,PRIVILEGE_TYPE,IS_GRANTABLE FROM "
                                           "information_schema.TABLE_PRIVILEGES" + where, (ACCOUNT,)):
        if privilege != "SELECT" or grantable != "NO" or table in SENSITIVE:
            raise Stop("Acesso direto inesperado ou sensível. Revisar antes de migrar.")
        direct[table] = {"SELECT"}
    return present, bool(schema), direct


def check_boards(present, allowed):
    if BOARDS.is_symlink():
        raise Stop("Diretório de dashboards inesperado.")
    files = sorted(BOARDS.glob("*.json"))
    if not files:
        raise Stop("Nenhum dashboard provisionado encontrado.")
    refs = set()
    for number, path in enumerate(files, 1):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise Stop("Arquivo de dashboard inesperado.")
            data = source.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise Stop("Dashboard maior que 16 MiB.")
        board = json.loads(data)
        if not isinstance(board, dict):
            raise Stop("Dashboard fora do perfil esperado.")
        # Nunca executar SQL vindo do diretório gravável pelo Grafana.
        names = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", json.dumps(board, ensure_ascii=False)))
        refs.update(names & present)
        # Exibir apenas identificadores simples. Não imprimir consultas, URLs ou títulos.
        label = path.name if re.fullmatch(r"[a-zA-Z0-9_-]{1,100}\.json", path.name) else f"arquivo #{number}"
        scans = names & policy["SCAN_DASHBOARD"]
        if scans:
            print(f"{label} | Referências TCP/UDP: {', '.join(sorted(scans))}", flush=True)
            if scans - present:
                raise Stop(f"{label} depende de tabelas ausentes no MariaDB: {', '.join(sorted(scans - present))}.")
        for name in sorted((names & present) - allowed):
            obj = name if re.fullmatch(r"[a-zA-Z0-9_]{1,64}", name) else "identificador omitido"
            print(f"{label} | Fora do plano de leitura: {obj}", flush=True)
    if not refs:
        raise Stop("Não foi possível identificar objetos do banco nos dashboards.")
    missing = refs - allowed
    if missing:
        raise Stop(f"{len(missing)} objetos fora do plano. Revisar dependências locais.")
    print(f"Painéis em arquivo: {len(files)}. Objetos do banco identificados nos arquivos: {len(refs)}.")


def password():
    if ENV.is_symlink() or not ENV.is_file() or ENV.stat().st_uid != 0 or ENV.stat().st_mode & 0o027:
        raise Stop("Confira proprietário e permissões de grafana.env.")
    values = re.findall(r"^ORBYMON_GRAFANA_DB_PASSWORD=([a-f0-9]{48})$", ENV.read_text(), re.M)
    if len(values) != 1:
        raise Stop("Credencial do Grafana fora do formato do instalador.")
    return values[0]


def probe(connect, identity, tables, restricted):
    # Conexão nova para verificar as permissões efetivamente aplicadas pelo servidor.
    with connect() as db, db.cursor() as cur:
        cur.execute("START TRANSACTION READ ONLY")
        actual = rows(cur, IDENTITY)[0]
        if actual[:-1] != identity or actual[-1] != USER + "@" + HOST:
            raise Stop("A conta TCP ou a instância difere do esperado.")
        for name in sorted(tables):
            if not re.fullmatch(r"orby_[a-z0-9_]+", name):
                raise Stop("Nome de objeto fora do perfil esperado.")
            cur.execute(f"SELECT * FROM orbymon.`{name}` LIMIT 0")
        for name in sorted(SENSITIVE):
            try:
                cur.execute(f"SELECT 1 FROM orbymon.`{name}` LIMIT 0")
            except Exception as exc:
                if not restricted or exc.args[:1] != (1142,):
                    raise
            else:
                if restricted:
                    raise Stop("Acesso administrativo ainda disponível.")
    print(f"Leitura verificada em {len(tables)} objetos. Tabelas administrativas " +
          ("bloqueadas." if restricted else "ainda acessíveis pelo SELECT geral."))


def backup(changes):
    path = Path(tempfile.mkdtemp(prefix="orbyflow-grafana-", dir="/root")) / "restore.sql"
    with path.open("x") as out:
        os.fchmod(out.fileno(), 0o600)
        for _, inverse in reversed(changes):
            out.write(inverse + ";\n")
        out.flush()
        os.fsync(out.fileno())
    print("Reversão SQL para migração completa:", path, flush=True)


def migrate(cur, connect, apply):
    if rows(cur, "SELECT GET_LOCK('orbymon.pilot.grafana', 0)")[0][0] != 1:
        raise Stop("Outra verificação do Grafana em andamento.")
    identity = rows(cur, IDENTITY)[0][:-1]
    present, broad, direct = state(cur)
    allowed = present & (policy["GRAFANA"] | set(direct))
    check_boards(present, allowed)
    probe(connect, identity, allowed, not broad)
    if not broad:
        print("Sem SELECT geral. Nenhuma alteração.")
        return
    changes = list(policy["plan"]("grafana", USER, present, {"SELECT"}, direct, False))
    print(f"Plano exclusivo do Grafana: {len(changes)-1} concessões SELECT e 1 revogação geral.")
    if not apply:
        print("Simulação concluída. Nenhuma permissão alterada.")
        return
    backup(changes)
    if state(cur) != (present, broad, direct):
        raise Stop("Privilégios ou catálogo mudaram durante a verificação. Nada aplicado.")
    try:
        for grant, _ in changes[:-1]:
            cur.execute(grant)
        if state(cur) != (present, True, {t: {"SELECT"} for t in allowed}):
            raise Stop("As permissões individuais não foram confirmadas.")
        cur.execute(changes[-1][0])
        if state(cur) != (present, False, {t: {"SELECT"} for t in allowed}):
            raise Stop("Acesso final diferente do planejado.")
        probe(connect, identity, allowed, True)
    except (Exception, KeyboardInterrupt):
        print("Falha. Tentando restaurar os acessos anteriores.", file=sys.stderr)
        try:
            _, general, now = state(cur)
            if not general:
                cur.execute(changes[-1][1])
            for table in sorted((set(now) - set(direct)) & allowed):
                cur.execute(f"REVOKE SELECT ON orbymon.{table} FROM {ACCOUNT}")
            if state(cur) != (present, True, direct):
                raise Stop("Estado diferente do original.")
        except Exception:
            raise Stop("Reversão incompleta. Conferir privilégios e arquivo SQL antes de prosseguir.") from None
        print("Permissões anteriores restauradas.", file=sys.stderr)
        raise
    print("Grafana restrito. Verifique os dashboards e renove as conexões antigas em janela de manutenção.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise Stop("Execute como root com o Python da instalação.")
    import pymysql
    secret = password()

    def connect():
        return pymysql.connect(host=HOST, port=3306, user=USER, password=secret, database="orbymon",
                               connect_timeout=5, read_timeout=10, write_timeout=10)

    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", database="orbymon",
                         autocommit=True, connect_timeout=5, read_timeout=15, write_timeout=10) as db, db.cursor() as cur:
        migrate(cur, connect, args.apply)


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("Verificação interrompida. " + str(exc))
    except Exception as exc:
        # Não registrar SQL, conteúdo de arquivos ou mensagens de autenticação.
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Verificação interrompida ({type(exc).__name__}, código {code}).")
