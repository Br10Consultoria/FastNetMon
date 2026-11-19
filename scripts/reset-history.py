#!/usr/bin/env python3
"""Reset irreversivel do HISTORICO OrbyFlow, preservando cadastros/configuracoes.

Uso:
  sudo /opt/orbymon/.venv/bin/python scripts/reset-history.py
  sudo /opt/orbymon/.venv/bin/python scripts/reset-history.py --execute

Nao cria backup. Nao para MariaDB, Grafana, gobgpd ou o monitor de disco.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "src"))
from fmn_filters.clickhouse import Client  # noqa: E402
from fmn_filters.admin.config_store import read_env  # noqa: E402

HISTORY_TABLES = (
    "orby_traffic_minute", "orby_ingested_files",
    "orby_ip_pairs_minute", "orby_ip_ingested_files",
    "orby_flow_minute", "orby_flow_ingested_files",
    "orby_flow_agg_minute", "orby_flow_ip_minute",
    "orby_flow_port_5m", "orby_flow_remote_5m",
    "orby_nat_user_minute", "orby_nat_public_minute", "orby_nat_heavy_minute",
    "orby_attack_events", "orby_attack_analysis", "orby_alerts",
    "orby_notify_incidents", "orby_bidir_rule_state", "orby_bidir_checks",
    "orby_ddos_rule_state", "orby_ddos_checks",
    "orby_filter_rule_state", "orby_filter_rule_samples", "orby_filter_incidents",
    "orby_health", "orby_baseline", "orby_threat_hits", "orby_threat_inbound",
)
# NUNCA incluir aqui: usuarios, configuracao do detector, filtros, blocos,
# clientes, interface names, excecoes, status de mitigacao/BGP, etc.
CH_TABLES = ("flow_minute", "orby_ip_pairs_minute", "orby_sync_state")
FLOW_DIR = Path("/var/lib/orbymon/flows")
NAT_DIR = Path("/var/log/orbymon/a10nat")
A10_RAW = Path("/var/log/orbymon/a10")
SPOOL = Path("/var/lib/orbymon/clickhouse-spool")
TIMERS = (
    "orbymon-traffic-huawei.timer", "orbymon-ip-huawei.timer",
    "orbymon-ip-mikrotik.timer", "orbymon-flow-rollup-huawei.timer",
    "orbymon-bidir-huawei.timer", "orbymon-ddos-huawei.timer",
    "orbymon-filter-rules.timer", "orbymon-attack-analysis.timer",
    "orbymon-telegram.timer", "orbymon-health.timer",
    "orbymon-retention.timer", "orbymon-reputation.timer",
    "orbymon-threat-intel.timer", "orbymon-mitigation.timer",
    "orbymon-calibrate.timer", "orbymon-exceptions.timer",
    "orbymon-backup.timer", "orbymon-weekly-report.timer",
)
SERVICES = (
    "orbymon-traffic-huawei.service", "orbymon-ip-huawei.service",
    "orbymon-ip-mikrotik.service", "orbymon-flow-rollup-huawei.service",
    "orbymon-bidir-huawei.service", "orbymon-ddos-huawei.service",
    "orbymon-filter-rules.service", "orbymon-attack-analysis.service",
    "orbymon-telegram.service", "orbymon-health.service",
    "orbymon-a10-nat.service", "orbymon-nfcapd@huawei.service",
    "orbymon-nfcapd@mikrotik.service",
)


def cmd(*args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True)


def is_active(unit):
    return cmd("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def exists_unit(unit):
    return cmd("systemctl", "show", "-p", "LoadState", "--value", unit).stdout.strip() == "loaded"


def maria(sql):
    return cmd("mariadb", "--batch", "--skip-column-names", "-e", sql).stdout.strip()


def clickhouse_admin():
    path = Path("/etc/orbymon/clickhouse-admin.env")
    if not path.is_file():
        if is_active("clickhouse-server.service"):
            raise RuntimeError("ClickHouse ativo sem credencial admin: abortando para evitar reset parcial")
        return None
    env = read_env(path)
    client = Client.from_env(env)
    if client is None or client.user != "orbyflow_admin" or client.database != "orbyflow":
        raise RuntimeError("ClickHouse: credenciais admin ou banco inesperados")
    if not is_active("clickhouse-server.service"):
        raise RuntimeError("ClickHouse configurado mas inativo; inicie antes de limpar")
    if client.query("SELECT 1 AS ok")[0]["ok"] != 1:
        raise RuntimeError("ClickHouse nao responde")
    return client


def remove_files(directory, pattern, recursive=False):
    if not directory.is_dir():
        return 0
    count = 0
    for path in (directory.glob("*" + "/" + pattern) if recursive else directory.glob(pattern)):
        if path.is_symlink():
            raise RuntimeError("Link simbolico encontrado, abortando: " + str(path))
        if path.is_file():
            path.unlink()
            count += 1
    return count


def remove_historical_files():
    for path in (FLOW_DIR, NAT_DIR, A10_RAW, SPOOL):
        if path.is_symlink():
            raise RuntimeError("Diretorio com link simbolico, abortando: " + str(path))
    print("nfcapd apagados:", remove_files(FLOW_DIR, "nfcapd.20*", recursive=True), flush=True)
    print("NAT horarios apagados:", remove_files(NAT_DIR, "nat-events-*"), flush=True)
    print("Spool ClickHouse apagados:", remove_files(SPOOL, "*.tsv.gz"), flush=True)
    print("A10 syslog rotacionado:", remove_files(A10_RAW, "a10-current.ndjson-*"), flush=True)
    live = A10_RAW / "a10-current.ndjson"
    if live.is_symlink():
        raise RuntimeError("Log A10 ativo e um symlink")
    if live.is_file():
        # Rsyslog permanece ligado; truncate mantem ownership e file descriptor.
        with live.open("r+b") as fd:
            fd.truncate(0)
        print("A10 syslog ativo truncado", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Zera historico OrbyFlow sem backup")
    parser.add_argument("--execute", action="store_true", help="EXCLUI dados definitivamente")
    args = parser.parse_args()
    if not args.execute:
        print("SIMULACAO: remover registros de", len(HISTORY_TABLES), "tabelas MariaDB,")
        print("capturas NetFlow, logs NAT, checkpoints, spool e", len(CH_TABLES), "tabelas ClickHouse.")
        print("PRESERVADO: esquemas, usuarios, filtros, ASN, blocos, RADIUS, Grafana, regras e credenciais.")
        print("Sem backup. Para executar: sudo /opt/orbymon/.venv/bin/python scripts/reset-history.py --execute")
        return 0
    if os.geteuid() != 0:
        raise RuntimeError("Execute como root")
    print("VALIDACAO: usuario root OK", flush=True)
    if shutil.which("mariadb") is None:
        raise RuntimeError("Cliente MariaDB nao instalado")
    schema = maria("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='orbymon'")
    if schema != "1":
        raise RuntimeError("Banco orbymon nao existe")
    existing = set(maria("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon'").splitlines())
    if not {"orby_flow_minute", "orby_ip_pairs_minute", "orby_traffic_minute"} <= existing:
        raise RuntimeError("Esquema MariaDB incompleto; abortado para evitar estado misturado")
    print("VALIDACAO: esquema MariaDB OK; conferindo acesso ClickHouse", flush=True)
    ch = clickhouse_admin()  # validar antes de qualquer exclusao
    print("VALIDACAO: ClickHouse OK" if ch is not None else "VALIDACAO: ClickHouse ausente/inativo", flush=True)
    active_timers = []
    active_services = []
    print("IRREVERSIVEL: nao sera feito backup; iniciando limpeza.", flush=True)
    try:
        # Parar primeiro os agendamentos e depois todos os produtores da lista.
        for unit in TIMERS:
            if exists_unit(unit):
                if is_active(unit):
                    active_timers.append(unit)
                cmd("systemctl", "stop", unit)
        for unit in SERVICES:
            if exists_unit(unit):
                if is_active(unit):
                    active_services.append(unit)
                cmd("systemctl", "stop", unit)
        remove_historical_files()
        for table in HISTORY_TABLES:
            if table in existing:
                print("TRUNCATE orbymon." + table, flush=True)
                maria("TRUNCATE TABLE orbymon." + table)
        if ch is not None:
            for table in CH_TABLES:
                print("TRUNCATE orbyflow." + table, flush=True)
                ch.execute("TRUNCATE TABLE IF EXISTS orbyflow." + table + " SYNC")
        print("HISTORICO ZERADO. A coleta recomeçara com novos arquivos.", flush=True)
    finally:
        # Retomar so as unidades que estavam ativas antes da limpeza.
        for unit in active_services:
            try:
                cmd("systemctl", "start", unit)
            except Exception:
                print("ALERTA: nao foi possivel religar " + unit, file=sys.stderr)
        for unit in active_timers:
            try:
                cmd("systemctl", "start", unit)
            except Exception:
                print("ALERTA: nao foi possivel religar " + unit, file=sys.stderr)
    print(cmd("df", "-h", "/").stdout, end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # A configuracao pode conter credenciais; nao ecoar erros externos,
        # URLs de API nem comandos com tokens no terminal.
        msg = str(exc)
        safe = (
            "Execute como root",
            "Cliente MariaDB nao instalado",
            "Banco orbymon nao existe",
            "Esquema MariaDB incompleto; abortado para evitar estado misturado",
            "ClickHouse ativo sem credencial admin: abortando para evitar reset parcial",
            "ClickHouse: credenciais admin ou banco inesperados",
            "ClickHouse configurado mas inativo; inicie antes de limpar",
            "ClickHouse nao responde",
        )
        reason = msg if msg in safe else type(exc).__name__
        print("ERRO NA LIMPEZA: %s" % reason, file=sys.stderr)
        raise SystemExit(1)
