#!/usr/bin/env python3
"""Diagnóstico somente leitura ou migração explícita da conta do pipeline do piloto."""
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


USER = "orbymon_writer"
ACCOUNT = f"'{USER}'@'{HOST}'"
# Perfil exclusivo do piloto. Não provisionar outros servidores a partir destes direitos.
PILOT_TABLES = POLICY["PIPELINE_READ"] - tables("""
bgp_watch bgp_watch_checks cgnat_signal_summary cgnat_outbound_windows cgnat_window_status
cgnat_port_notify_state cgnat_port_activity_view
""")
# Direitos existentes dos módulos baseline, filter-rules, reputation e threat-intel.
PILOT_EXTRA = {
    "UPDATE": tables("exception_prefixes"),
    "DELETE": tables("baseline filter_rule_state reputation_listings reputation_sources threat_sources"),
}
PILOT_RIGHTS = {
    name: {r for r, group in EXPECTED.items() if name in group or name in PILOT_EXTRA.get(r, set())}
    for name in PILOT_TABLES
}
# Conferir cada uma das 18 concessões da simulação anterior, além dos totais.
PILOT_ADDITIONS = {
    **{t: GENERAL for t in tables("""
        alerts bidir_rule_state ddos_checks ddos_rule_state flow_minute ingested_files interface_names
        ip_ingested_files ip_pairs_minute nat_user_minute notify_incidents traffic_minute
    """)},
    **{t: {"SELECT"} for t in tables("country_names investigation_notes udp_investigation_notes")},
    **{t: {"INSERT", "UPDATE"} for t in tables("bidir_checks flow_ingested_files")},
    "orby_attack_events": {"UPDATE"},
}


class State(NamedTuple):
    present: set
    other: set
    general: set
    direct: dict
    private: dict

    def additions(self):
        return dict(POLICY["additions"]("writer", self.present, self.general, self.direct, False))


def snapshot(root, user=USER):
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
    return State(present, other, general, direct, private)


def inspect(root, writer, user):
    for cur in (root, writer):
        cur.execute("START TRANSACTION READ ONLY")
    identity = rows(root, IDENTITY)[0]
    if rows(writer, IDENTITY)[0] != (*identity[:-1], user + "@" + HOST):
        raise Stop("A conta TCP ou instância não corresponde ao pipeline local.")
    state = snapshot(root, user)
    present, other, general, direct, private = state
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
    additions = state.additions()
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
    print("Escrita conferida apenas nos metadados.")
    if not general:
        for name in sorted(PANEL & present):
            try:
                writer.execute(f"SELECT * FROM orbymon.`{name}` LIMIT 0")
            except Exception as exc:
                if exc.args[:1] != (1142,):
                    raise
            else:
                raise Stop(f"Leitura administrativa ainda disponível em {name}.")
        print(f"Leituras administrativas recusadas: {len(PANEL & present)}.")
    return state


def reviewed_plan(state):
    if (state.present != PILOT_TABLES | PANEL or state.other != {"orby_threat_netmap_evidence"}
            or state.private != {t: PRIVATE[t] for t in state.other}):
        raise Stop("Inventário diferente do piloto revisado.")
    additions = state.additions()
    projected = {t: state.direct.get(t, set()) | additions.get(t, set()) for t in PILOT_TABLES}
    if projected != PILOT_RIGHTS or set(state.direct) - PILOT_TABLES:
        changed = sorted(t for t in PILOT_TABLES if projected[t] != PILOT_RIGHTS[t])
        raise Stop("Privilégios diferentes do perfil revisado. Conferir tabelas: " + ", ".join(changed))
    if not state.general:
        return []
    if state.general != GENERAL or additions != PILOT_ADDITIONS or len(state.direct) != 52:
        raise Stop("O plano mudou desde a simulação do piloto.")
    changes = list(POLICY["plan"]("writer", USER, state.present, state.general, state.direct, False))
    expected = []
    for table, group in sorted(PILOT_ADDITIONS.items()):
        rights = ",".join(sorted(group))
        expected.append((f"GRANT {rights} ON orbymon.{table} TO {ACCOUNT}",
                         f"REVOKE {rights} ON orbymon.{table} FROM {ACCOUNT}"))
    expected.append((f"REVOKE INSERT,SELECT,UPDATE ON orbymon.* FROM {ACCOUNT}",
                     f"GRANT INSERT,SELECT,UPDATE ON orbymon.* TO {ACCOUNT}"))
    if changes != expected:
        raise Stop("SQL diferente do plano revisado.")
    return changes


def backup(changes):
    directory = Path(tempfile.mkdtemp(prefix="orbyflow-pipeline-sql-", dir="/root"))
    path = directory / "restore.sql"
    with path.open("x") as out:
        os.fchmod(out.fileno(), 0o600)
        for _, inverse in reversed(changes):
            out.write(inverse + ";\n")
        out.flush()
        os.fsync(out.fileno())
    print("Reversão SQL para migração completa:", path, flush=True)


def restore(root, original, attempted):
    current = snapshot(root)
    if current.general != original.general:
        root.execute(f"GRANT INSERT,SELECT,UPDATE ON orbymon.* TO {ACCOUNT}")
        current = snapshot(root)
        if current.general != original.general:
            raise Stop("Direitos gerais não restaurados.")
    for name in sorted(attempted):
        added = (current.direct.get(name, set()) - original.direct.get(name, set())) & PILOT_ADDITIONS[name]
        if added:
            rights = ",".join(sorted(added))
            root.execute(f"REVOKE {rights} ON orbymon.{name} FROM {ACCOUNT}")
    if snapshot(root) != original:
        raise Stop("Estado original não confirmado.")


def migrate(root, connect):
    # O bloqueio é liberado ao fechar a conexão administrativa.
    if rows(root, "SELECT GET_LOCK('orbymon.pilot.pipeline', 0)")[0][0] != 1:
        raise Stop("Outra migração do pipeline em andamento.")

    def verify():
        try:
            with connect() as conn, conn.cursor() as writer:
                return inspect(root, writer, USER)
        finally:
            root.execute("ROLLBACK")  # encerrar leitura antes de alterar privilégios

    original = verify()
    changes = reviewed_plan(original)
    if not changes:
        print("Pipeline já restrito. Nenhuma alteração.")
        return
    ready = original._replace(direct=PILOT_RIGHTS)
    backup(changes)
    if snapshot(root) != original:
        raise Stop("Os privilégios ou o inventário mudaram. Nada aplicado.")
    attempted = set()
    try:
        for name, (grant, _) in zip(sorted(PILOT_ADDITIONS), changes[:-1], strict=True):
            attempted.add(name)
            root.execute(grant)
        if snapshot(root) != ready:
            raise Stop("Concessões por tabela não confirmadas.")
        root.execute(changes[-1][0])
        if verify() != ready._replace(general=set()):
            raise Stop("Estado final diferente do plano.")
    except (Exception, KeyboardInterrupt):
        print("Falha. Tentando restaurar as permissões anteriores.", file=sys.stderr)
        try:
            restore(root, original, attempted)
        except Exception:
            raise Stop("Reversão não confirmada. Revise os direitos atuais e o SQL salvo.") from None
        print("Permissões anteriores restauradas e conferidas.", file=sys.stderr)
        raise
    print("Pipeline restrito. Confira a ingestão e as filas após o próximo ciclo.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--apply", action="store_true")
    parser.add_argument("--expect-grants", type=int, choices=[18])
    args = parser.parse_args()
    if args.apply != (args.expect_grants is not None):
        parser.error("Use --expect-grants 18 somente e obrigatoriamente com --apply.")
    if os.geteuid() != 0:
        raise Stop("Execute com root e o Python da instalação.")
    import pymysql
    user, password = credentials(ENV)
    if args.apply and user != USER:
        raise Stop("A migração é exclusiva da conta orbymon_writer do piloto.")
    options = dict(database="orbymon", connect_timeout=5, read_timeout=15, write_timeout=10)

    def connect():
        return pymysql.connect(host=HOST, port=3306, user=user, password=password, **options)

    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", autocommit=True,
                         **options) as db, db.cursor() as root:
        if args.apply:
            migrate(root, connect)
        else:
            with connect() as pipeline, pipeline.cursor() as writer:
                state = inspect(root, writer, user)
            if user == USER:
                reviewed_plan(state)
                print("Perfil do piloto conferido por tabela e privilégio.")
            print("Diagnóstico concluído. Nenhum dado ou privilégio alterado.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("Operação interrompida. " + str(exc))
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Operação interrompida ({type(exc).__name__}, código {code}).")
