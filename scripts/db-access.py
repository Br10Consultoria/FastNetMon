#!/usr/bin/env python3
"""Privilégios locais do OrbyFlow. Por padrão só mostra o plano."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys


def tables(names):
    return {"orby_" + name for name in names.split()}


# Catálogo explícito. Nenhuma tabela futura é liberada por prefixo.
# Portas e scans é gerado durante o deploy. Os detectores usam MariaDB
# mesmo quando os gráficos de tráfego do painel usam ClickHouse.
SCAN_DASHBOARD = tables("scan_findings scan_windows udp_findings udp_windows")
GRAFANA = SCAN_DASHBOARD | tables("""
alerts asn_group_members attack_analysis attack_events cgnat_port_activity_view
cgnat_signal_summary cgnat_window_status country_names ddos_checks filter_incidents
filter_rule_samples filter_rule_state filter_rules flow_agg_minute flow_ip_minute
flow_minute flow_port_5m flow_remote_5m interface_names ip_ingested_files
ip_pairs_minute nat_heavy_minute nat_public_minute nat_user_minute net_prefixes
reputation_listings reputation_sources threat_hits threat_netmap_view threat_sources
""")
SOC = SCAN_DASHBOARD | tables("""
behavior_findings behavior_windows behavior_long_findings behavior_long_windows
bgp_watch bgp_watch_checks cgnat_outbound_windows investigation_notes
soc_cases soc_case_decisions soc_case_observations threat_inbound udp_investigation_notes
""")
REFERENCE = tables("""
asn_groups baseline bidir_checks customer_prefixes customers exception_prefixes
exceptions health mitigations mitigation_status notify_incidents
""")
ADMIN = GRAFANA | SOC | REFERENCE | tables("""
admin_audit admin_login_fail admin_users analysis_recent analysis_views saved_filters
flow_ingested_files ingested_files traffic_minute
""")
# Os demais módulos concedem escrita nas suas próprias tabelas em setup-*.sh.
PIPELINE_WRITE = tables("""
alerts traffic_minute ingested_files ddos_rule_state ddos_checks ip_pairs_minute
ip_ingested_files interface_names flow_minute flow_ingested_files nat_user_minute
attack_events bidir_rule_state bidir_checks notify_incidents
soc_cases soc_case_decisions soc_case_observations
""")
PIPELINE_READ = GRAFANA | SOC | REFERENCE | PIPELINE_WRITE | tables("""
behavior_chunks behavior_snapshots cgnat_port_notify_state f2_outbox f4_outbox
scan_notify_state threat_c2_notify_state
""")


# Métricas locais somente para o Grafana, sem ampliar as credenciais da ingestão.
GRAFANA = GRAFANA | tables("pilot_history pilot_space pilot_checks")


def query(sql):
    # Nenhuma consulta lê colunas com senhas ou comandos SHOW GRANTS.
    result = subprocess.run(["mariadb", "--protocol=socket", "--batch", "--skip-column-names",
                             "orbymon"], input=sql + ";\n", capture_output=True, text=True,
                            check=True, timeout=30)
    return [line.split("\t") for line in result.stdout.splitlines()]


def additions(role, present, schema, direct, prepare):
    """Direitos individuais novos, compartilhados pela simulação e pelo plano SQL."""
    read = {"grafana": GRAFANA, "admin": ADMIN, "writer": PIPELINE_READ}[role]
    writes = PIPELINE_WRITE if role == "writer" else set()
    for table in sorted(present & read):
        desired = {"SELECT", "INSERT", "UPDATE"} if table in writes else {"SELECT"}
        # Migração só substitui direitos já existentes no schema.
        missing = (desired if prepare else desired & schema) - direct.get(table, set())
        if missing:
            yield table, missing


def plan(role, user, present, schema, direct, prepare):
    if not re.fullmatch(r"[A-Za-z0-9_]+", user):
        raise ValueError("Nome de conta inválido")
    account = f"'{user}'@'127.0.0.1'"
    managed = {"SELECT", "INSERT", "UPDATE"} if role == "writer" else {"SELECT"}
    for table, missing in additions(role, present, schema, direct, prepare):
        rights = ",".join(sorted(missing))
        yield (f"GRANT {rights} ON orbymon.{table} TO {account}",
               f"REVOKE {rights} ON orbymon.{table} FROM {account}")
    if not prepare and schema & managed:
        rights = ",".join(sorted(schema & managed))
        yield (f"REVOKE {rights} ON orbymon.* FROM {account}",
               f"GRANT {rights} ON orbymon.* TO {account}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--writer", default="orbymon_writer")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--prepare", choices=["admin", "grafana", "writer", "all"])
    mode.add_argument("--restrict", type=Path, metavar="ROLLBACK_SQL")
    args = p.parse_args()
    if args.writer in {"root", "mysql", "orbymon_admin", "orbymon_grafana"}:
        raise ValueError("Exige contas separadas para o pipeline e o painel")
    present = {r[0] for r in query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon'")}
    accounts = {r[0] for r in query("SELECT User FROM mysql.user WHERE Host='127.0.0.1'")}
    changes = []
    for role, user in (("grafana", "orbymon_grafana"), ("admin", "orbymon_admin"), ("writer", args.writer)):
        if args.prepare not in (None, "all", role):
            continue
        if user not in accounts:
            if args.prepare == role or (args.restrict and role == "writer"):
                raise ValueError(f"Conta local ausente para {role}")
            continue
        if not re.fullmatch(r"[A-Za-z0-9_]+", user):
            raise ValueError("Nome de conta inválido")
        where = f"TABLE_SCHEMA='orbymon' AND GRANTEE=CONCAT(QUOTE('{user}'),'@',QUOTE('127.0.0.1'))"
        schema = {r[0] for r in query("SELECT PRIVILEGE_TYPE FROM information_schema.SCHEMA_PRIVILEGES WHERE " + where)}
        direct = {}
        for table, privilege in query("SELECT TABLE_NAME, PRIVILEGE_TYPE FROM information_schema.TABLE_PRIVILEGES WHERE " + where):
            direct.setdefault(table, set()).add(privilege)
        changes.extend(plan(role, user, present, schema, direct, bool(args.prepare)))
    if args.restrict and not {"orby_admin_users", "orby_attack_events", "orby_health"} <= present:
        raise ValueError("Schema local incompleto")
    if not args.prepare and not args.restrict:
        for sql, _ in changes:
            print(sql + ";")
        return
    # Preparar os acessos de todas as contas antes da primeira revogação.
    changes.sort(key=lambda pair: pair[0].startswith("REVOKE"))
    if args.restrict:
        with os.fdopen(os.open(args.restrict, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as rollback:
            for _, inverse in reversed(changes):
                rollback.write(inverse + ";\n")
            rollback.flush()
            os.fsync(rollback.fileno())
    if changes:
        query(";\n".join(sql for sql, _ in changes))
    print(f"MariaDB: {len(changes)} ajustes de acesso local")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Falha ao preparar privilégios ({type(exc).__name__}). Confira a conta e o socket local.")
