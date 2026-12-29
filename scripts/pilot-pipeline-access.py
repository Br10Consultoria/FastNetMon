#!/usr/bin/env python3
"""Confira o plano da conta do pipeline em transações somente leitura. Não aplica alterações."""
import argparse
import os
from pathlib import Path
import re
import runpy
import stat
import sys

POLICY = runpy.run_path(str(Path(__file__).with_name("db-access.py")))
tables = POLICY["tables"]
HOST = "127.0.0.1"
IDENTITY = "SELECT @@hostname,@@port,@@server_id,@@datadir,CURRENT_USER()"
ENV = Path("/etc/orbymon/pipeline.env")
GENERAL = {"SELECT", "INSERT", "UPDATE"}
PANEL = tables("admin_users admin_login_fail admin_audit saved_filters analysis_views analysis_recent")
REQUIRED = tables("""
attack_events notify_incidents health flow_minute flow_ingested_files ip_pairs_minute ip_ingested_files
f2_outbox f4_outbox behavior_snapshots behavior_long_windows filter_rules
""")
# Referência para os módulos instalados. Nunca conceder automaticamente direitos deste inventário.
MODULE_WRITES = tables("""
attack_analysis baseline behavior_chunks behavior_findings behavior_long_findings behavior_long_windows
behavior_snapshots behavior_windows bgp_watch bgp_watch_checks cgnat_outbound_windows cgnat_port_notify_state
cgnat_signal_summary f2_outbox f4_outbox filter_incidents filter_rule_samples filter_rule_state
flow_agg_minute flow_ip_minute flow_port_5m flow_remote_5m health mitigation_status mitigations
nat_heavy_minute nat_public_minute reputation_listings reputation_sources scan_findings scan_notify_state
scan_windows threat_c2_notify_state threat_hits threat_inbound threat_sources udp_findings udp_windows
""")
RETENTION = tables("""
asn_group_members attack_analysis behavior_chunks behavior_findings behavior_long_findings
behavior_long_windows behavior_snapshots behavior_windows bgp_watch bgp_watch_checks
cgnat_outbound_windows cgnat_signal_summary exception_prefixes exceptions filter_incidents
filter_rule_samples flow_agg_minute flow_ingested_files flow_ip_minute flow_minute flow_port_5m
flow_remote_5m health ip_ingested_files ip_pairs_minute nat_heavy_minute nat_public_minute
nat_user_minute net_prefixes scan_findings scan_notify_state scan_windows threat_hits threat_inbound
udp_findings udp_windows
""")
EXPECTED = {
    "SELECT": POLICY["PIPELINE_READ"],
    "INSERT": POLICY["PIPELINE_WRITE"] | MODULE_WRITES | tables("asn_group_members exception_prefixes net_prefixes"),
    "UPDATE": POLICY["PIPELINE_WRITE"] | MODULE_WRITES | tables("exceptions"),
    "DELETE": RETENTION,
}
PRIVATE = {
    "orby_threat_netmap_evidence": {"SELECT", "INSERT", "DELETE"},
    "orby_netmap_versions": {"SELECT"},
    **{name: set(EXPECTED) for name in tables("cgnat_private_windows cgnat_port_activity cgnat_port_destinations")},
}


class Stop(Exception):
    pass


def credentials(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o027:
            raise Stop("Revise proprietário e permissões de pipeline.env.")
        fields = {}
        for line in source:
            if not re.match(r"\s*ORBYMON_DB_(HOST|PORT|NAME|USER|PASSWORD)\s*=", line):
                continue
            match = re.fullmatch(r"""ORBYMON_DB_(\w+)=(['"]?)([A-Za-z0-9_.@%+=-]+)\2""", line.strip())
            if not match or match[1] in fields:
                raise Stop("Configuração de banco ambígua ou fora do formato do instalador.")
            fields[match[1]] = match[3]
    user = fields.get("USER", "")
    if (fields.get("HOST") != HOST or fields.get("NAME") != "orbymon" or fields.get("PORT", "3306") != "3306"
            or not re.fullmatch(r"[a-zA-Z0-9_]+", user) or not fields.get("PASSWORD")
            or user.lower() in {"root", "mysql", "orbymon_admin", "orbymon_grafana"}):
        raise Stop("Exige conta dedicada e conexão MariaDB local padrão.")
    return user, fields["PASSWORD"]


def rows(cur, sql, args=()):
    cur.execute(sql, args)
    return cur.fetchall()


def inspect(root, writer, user):
    for cur in (root, writer):
        cur.execute("START TRANSACTION READ ONLY")
    identity = rows(root, IDENTITY)[0]
    if rows(writer, IDENTITY)[0] != (*identity[:-1], user + "@" + HOST):
        raise Stop("A conta TCP ou instância não corresponde ao pipeline local.")
    if rows(root, "SELECT 1 FROM mysql.roles_mapping WHERE User=%s AND Host=%s", (user, HOST)):
        raise Stop("Revisar papéis adicionais do pipeline.")
    grantee = (f"'{user}'@'{HOST}'",)
    if rows(root, "SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=%s AND PRIVILEGE_TYPE<>'USAGE'", grantee):
        raise Stop("Revisar privilégios globais do pipeline.")
    where = " WHERE GRANTEE=%s AND TABLE_SCHEMA IN ('orbymon','orbymon_private')"
    if rows(root, "SELECT 1 FROM information_schema.COLUMN_PRIVILEGES" + where, grantee):
        raise Stop("Revisar acessos por coluna.")
    general = set()
    for schema, right, grantable in rows(root, "SELECT TABLE_SCHEMA,PRIVILEGE_TYPE,IS_GRANTABLE "
                                          "FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE=%s", grantee):
        if schema != "orbymon" or right not in GENERAL or grantable != "NO":
            raise Stop("Acesso geral inesperado no banco principal ou privado.")
        general.add(right)
    direct, private = {}, {}
    for schema, table, right, grantable in rows(root, "SELECT TABLE_SCHEMA,TABLE_NAME,PRIVILEGE_TYPE,IS_GRANTABLE "
                                               "FROM information_schema.TABLE_PRIVILEGES" + where, grantee):
        if right not in EXPECTED or grantable != "NO":
            raise Stop("Privilégio direto inesperado.")
        target = direct if schema == "orbymon" else private
        target.setdefault(table, set()).add(right)
    objects = rows(root, "SELECT TABLE_SCHEMA,TABLE_NAME FROM information_schema.TABLES "
                   "WHERE TABLE_SCHEMA IN ('orbymon','orbymon_private')")
    present = {t for s, t in objects if s == "orbymon"}
    other = {t for s, t in objects if s == "orbymon_private"}
    if not REQUIRED <= present:
        raise Stop("Esquema incompleto para o piloto. Faltam: " + ", ".join(sorted(REQUIRED - present)))
    if PANEL & direct.keys():
        raise Stop("Acesso direto a objetos administrativos. Revisar separadamente.")
    if set(direct) - present or set(private) - other:
        raise Stop("Há privilégios para objetos ausentes.")
    catalog = present & POLICY["PIPELINE_READ"]
    excluded = present - catalog
    if excluded - PANEL or (set(private) | other) - PRIVATE.keys():
        raise Stop("Objetos locais fora do inventário. Revisar dependências antes de restringir.")
    additions = dict(POLICY["additions"]("writer", present, general, direct, False))
    print("Conta e instância locais conferidas. Direitos gerais:", ", ".join(sorted(general)) or "nenhum")
    print(f"Objetos em orbymon: {len(present)}. Com direitos diretos: {len(direct)}.")
    print(f"Simulação: {len(additions)} GRANT e {int(bool(general))} REVOKE geral.")
    print("Objetos administrativos fora do plano:", ", ".join(sorted(excluded)) or "nenhum")
    issues = []
    for right, group in EXPECTED.items():
        projected = {t for t in catalog if right in direct.get(t, set()) | additions.get(t, set())}
        missing = (present & group) - projected
        print(f"{right}: {len(projected)} objetos previstos, {sum(right in v for v in additions.values())} novos.")
        if missing:
            issues.append(f"Revisar {right} de módulos: " + ", ".join(sorted(missing)))
    for name in sorted(other):
        if private.get(name, set()) - PRIVATE[name]:
            issues.append(f"Direitos adicionais no banco privado em {name}")
        missing = PRIVATE[name] - private.get(name, set())
        if missing:
            issues.append(f"Revisar banco privado em {name}: " + ", ".join(sorted(missing)))
    if issues:
        raise Stop(" | ".join(issues))
    # Só interpolar identificadores dos catálogos do projeto. Não ler conteúdo.
    for schema, group in (("orbymon", catalog), ("orbymon_private", other)):
        for name in sorted(group):
            writer.execute(f"SELECT * FROM {schema}.`{name}` LIMIT 0")
    print(f"Leituras atuais verificadas: orbymon={len(catalog)}, orbymon_private={len(other)}.")
    print("Escrita conferida apenas nos metadados. Nenhum dado ou privilégio alterado.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", required=True)
    parser.parse_args()
    if os.geteuid() != 0:
        raise Stop("Execute com root e o Python da instalação.")
    import pymysql
    user, password = credentials(ENV)
    options = dict(database="orbymon", connect_timeout=5, read_timeout=15, write_timeout=10)
    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", **options) as db, \
         pymysql.connect(host=HOST, port=3306, user=user, password=password, **options) as pipeline, \
         db.cursor() as root, pipeline.cursor() as writer:
        inspect(root, writer, user)


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("Diagnóstico interrompido. " + str(exc))
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Diagnóstico interrompido ({type(exc).__name__}, código {code}).")
