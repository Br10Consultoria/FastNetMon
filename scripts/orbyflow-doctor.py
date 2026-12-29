"""Diagnóstico local de leitura do OrbyFlow. Não repara, envia mensagens ou inicia serviços."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import shutil
import subprocess
import time


ETC = Path("/etc/orbymon")
DATA = Path("/var/lib/orbymon")
OK, REVIEW, CRITICAL = range(3)


def command(*argv):
    return subprocess.run(argv, capture_output=True, text=True, check=True, timeout=10).stdout


def sql(query):
    # Não executar arquivos de configuração do cliente nem comandos personalizados.
    return command("mariadb", "--no-defaults", "--protocol=socket", "--batch", "--skip-column-names",
                   "-e", "SET STATEMENT max_statement_time=5 FOR " + query, "orbymon").strip()


def version(raw):
    match = re.search(r"\b\d+\.\d+\.\d+\b", raw)
    if not match:
        raise ValueError
    return match.group()


def binary(path):
    return OK, version(command(path, "-V"))


def database():
    ver = version(sql("SELECT VERSION()"))
    objects = int(sql("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon'"))
    return OK if objects else CRITICAL, f"{ver}, {objects} objetos"


def privileges():
    count = int(sql("""SELECT COUNT(DISTINCT GRANTEE) FROM information_schema.SCHEMA_PRIVILEGES
                     WHERE TABLE_SCHEMA='orbymon' AND PRIVILEGE_TYPE IN ('SELECT','INSERT','UPDATE','DELETE')"""))
    sensitive = int(sql("""SELECT COUNT(DISTINCT GRANTEE) FROM information_schema.TABLE_PRIVILEGES
                         WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME='orby_admin_users'
                         AND GRANTEE <> CONCAT(QUOTE('orbymon_admin'),'@',QUOTE('127.0.0.1'))"""))
    return (CRITICAL if sensitive else REVIEW if count else OK,
            f"acesso geral em {count} conta(s), acesso direto extra a usuários em {sensitive} conta(s)")


def health():
    rows, warn, crit, unknown, age = map(int, sql("""SELECT COUNT(*), COALESCE(SUM(status='warn'),0),
        COALESCE(SUM(status='crit'),0), COALESCE(SUM(status='unknown'),0),
        COALESCE(TIMESTAMPDIFF(SECOND,MAX(updated_at),UTC_TIMESTAMP()),-1) FROM orby_health""").split())
    if rows == 0:
        return CRITICAL, "sem registros de saúde"
    level = CRITICAL if crit or not 0 <= age <= 600 else REVIEW if warn or unknown else OK
    return level, f"{rows} itens, {warn} avisos, {crit} críticos, {unknown} sem dados, última atualização {age}s"


def queue(name):
    pending, sending, age = map(int, sql(f"""SELECT COALESCE(SUM(state='pending'),0),
        COALESCE(SUM(state='sending'),0), COALESCE(TIMESTAMPDIFF(SECOND,MIN(created_at),UTC_TIMESTAMP()),0)
        FROM orby_{name}_outbox WHERE state IN ('pending','sending')""").split())
    return REVIEW if age > 600 or age < 0 else OK, f"{pending} pendentes, {sending} em envio, maior idade {age}s"


def filters():
    # Uma categoria por regra. Erro tem prioridade mesmo sem última janela.
    data = sql("""SELECT r.id, CASE
        WHEN COALESCE(s.last_error,'')<>'' THEN 'erro'
        WHEN s.last_bucket IS NULL THEN 'sem janela'
        WHEN s.last_bucket > UTC_TIMESTAMP() THEN 'no futuro'
        WHEN s.last_bucket < UTC_TIMESTAMP() - INTERVAL 10 MINUTE THEN 'atrasadas'
        ELSE 'recentes' END
        FROM orby_filter_rules r LEFT JOIN orby_filter_rule_state s ON s.rule_id=r.id
        WHERE r.enabled=1 ORDER BY r.id""")
    groups = {name: [] for name in ("recentes", "sem janela", "atrasadas", "no futuro", "erro")}
    for row in data.splitlines():
        rule_id, category = row.split("\t")
        groups[category].append(int(rule_id))
    enabled = sum(map(len, groups.values()))
    summary = ", ".join(f"{name}={len(ids)}" for name, ids in groups.items())
    if groups["erro"]:
        summary += ", IDs com erro=" + ",".join(map(str, groups["erro"][:20]))
    return REVIEW if enabled != len(groups["recentes"]) else OK, f"ligadas={enabled}, {summary}"


def ingestion():
    # ingested_at é TIMESTAMP na sessão local. O cálculo em segundos não mistura UTC e hora local.
    values = sql("""SELECT
        (SELECT UNIX_TIMESTAMP() - UNIX_TIMESTAMP(MAX(ingested_at)) FROM orby_flow_ingested_files),
        (SELECT UNIX_TIMESTAMP() - UNIX_TIMESTAMP(MAX(ingested_at)) FROM orby_ip_ingested_files)""")
    ages = [int(v) if v != "NULL" else None for v in values.split()]
    summary = ", ".join(f"{name} há {age}s" if age is not None else f"{name} sem registros"
                        for name, age in zip(("fluxos", "IPs"), ages, strict=True))
    return OK if all(age is not None and 0 <= age <= 600 for age in ages) else REVIEW, summary


def health_alerts():
    # O detalhe livre pode conter dados do assinante ou erros de serviços.
    data = sql("""SELECT check_key,status,bad_runs,TIMESTAMPDIFF(SECOND,updated_at,UTC_TIMESTAMP())
                  FROM orby_health WHERE status <> 'ok' ORDER BY check_key""")
    alerts = []
    level = OK
    for row in data.splitlines():
        key, status, runs, age = row.split("\t")
        if not re.fullmatch(r"[A-Za-z0-9_:/.-]{1,64}", key):
            key = "item"
        if status not in ("warn", "unknown", "crit"):
            status = "unknown"
        alerts.append(f"{key}={status} ({int(runs)} ciclos, atualizado há {int(age)}s)")
        level = max(level, CRITICAL if status == "crit" else REVIEW)
    return level, ", ".join(alerts) or "nenhum aviso registrado"


def filter_service():
    props = command("systemctl", "show", "orbymon-filter-rules.service",
                    "--property=LoadState,ExecStart,DropInPaths,NeedDaemonReload")
    fields = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
    start = fields.get("ExecStart", "")
    if fields.get("LoadState") != "loaded" or "fmn_filters.filter_rules" not in start:
        return REVIEW, "unidade ausente ou comando diferente do esperado"
    flags = [flag for flag in ("--telegram-env", "--notify-only") if flag in start]
    if fields.get("DropInPaths"):
        flags.append("complementos locais")
    if fields.get("NeedDaemonReload") != "no":
        flags.append("revisar unidade carregada")
    return (REVIEW, ", ".join(flags)) if flags else (OK, "sem opções explícitas de envio no ExecStart")


def installed_modules():
    reference = Path(__file__).resolve().parents[1] / "src/fmn_filters"
    installed = Path("/opt/orbymon/src/fmn_filters")
    differences = []
    for name in ("filter_rules.py", "attack_analysis.py", "mitigation.py"):
        path = installed / name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != (reference / name).stat().st_size
                or path.read_bytes() != (reference / name).read_bytes()):
            differences.append(name)
    if differences:
        return REVIEW, "ausentes ou diferentes da cópia consultada em disco: " + ", ".join(differences)
    return OK, "três arquivos iguais à cópia consultada em disco"


def clickhouse():
    lines = (ETC / "clickhouse-reader.env").read_text().splitlines()
    password = next(s.split("=", 1)[1] for s in lines if s.startswith("ORBYMON_CH_PASSWORD="))
    if not password:
        raise ValueError
    con = HTTPConnection("127.0.0.1", 8123, timeout=5)
    try:
        con.request("POST", "/?max_execution_time=5", body=(
            "SELECT (SELECT count() FROM orbyflow.flow_minute),"
            "(SELECT count() FROM orbyflow.orby_ip_pairs_minute) FORMAT TabSeparated"),
            headers={"X-ClickHouse-User": "orbyflow_reader", "X-ClickHouse-Key": password})
        response = con.getresponse()
        if response.status != 200:
            raise ValueError
        flows, pairs = map(int, response.read(128).split())
        return OK if flows and pairs else REVIEW, f"{flows} fluxos, {pairs} pares"
    finally:
        con.close()


def spool():
    files = [p.stat().st_mtime for p in (DATA / "clickhouse-spool").iterdir() if p.name.endswith(".tsv.gz")]
    age = int(time.time() - min(files)) if files else 0
    return REVIEW if age > 600 else OK, f"{len(files)} lotes, maior idade {age}s"


def unit(name):
    props = dict(line.split("=", 1) for line in command("systemctl", "show", name,
                 "--property=LoadState,ActiveState,UnitFileState,TimersCalendar").splitlines() if "=" in line)
    if props.get("LoadState") != "loaded":
        return REVIEW, "ausente ou mascarado"
    if props.get("ActiveState") != "active":
        if props.get("UnitFileState") == "disabled" and props.get("ActiveState") == "inactive":
            return REVIEW, "desabilitado"
        return CRITICAL, "inativo ou em falha"
    if name == "orbymon-behavior-long.timer":
        calendar = props.get("TimersCalendar", "")
        if "*:18:00 UTC" not in calendar or calendar.count("OnCalendar=") != 1:
            return REVIEW, "ativo, revisar agenda efetiva de 6/24h"
    return OK, "ativo"


def mitigation():
    cfg = json.loads((ETC / "mitigation.json").read_text())
    if cfg["mode"] not in ("off", "simulate") or cfg.get("bgp", {}).get("enabled", False) is not False:
        return CRITICAL, "revisar modo e BGP"
    pending = int(sql("SELECT COUNT(*) FROM orby_mitigations WHERE status IN ('active','approved','withdrawing')"))
    timer = command("systemctl", "show", "orbymon-mitigation.timer", "--property=ActiveState,UnitFileState")
    states = dict(line.split("=", 1) for line in timer.splitlines() if "=" in line)
    active = states.get("ActiveState", "")
    enabled = states.get("UnitFileState", "")
    if not re.fullmatch("[a-z-]+", active) or not re.fullmatch("[a-z-]+", enabled):
        active = enabled = "indisponível"
    idle = active == "inactive" and enabled == "disabled"
    level = CRITICAL if pending else OK if idle else REVIEW
    return level, (f"modo {cfg['mode']}, BGP desligado, {pending} ações pendentes, "
                   f"timer {active}/{enabled}")


def backups():
    files = [p for p in (DATA / "backups").iterdir()
             if p.name.startswith("orbymon-backup-") and p.name.endswith((".tar.gz", ".tar.gz.enc"))
             and not p.is_symlink() and p.is_file()]
    if not files:
        return CRITICAL, "nenhum arquivo encontrado"
    last = max(files, key=lambda p: p.stat().st_mtime)
    hours = int((time.time() - last.stat().st_mtime) / 3600)
    encrypted = last.name.endswith(".enc")
    if not last.stat().st_size or not 0 <= hours <= 36:
        return CRITICAL, "último arquivo vazio, antigo ou com data inválida"
    return OK if encrypted else REVIEW, f"{len(files)} arquivos, último há {hours}h, extensão .enc {'sim' if encrypted else 'não'}"


def protected(name):
    path = ETC / name
    st = path.lstat()
    if path.is_symlink() or not path.is_file() or st.st_uid or st.st_mode & 0o077 or not st.st_size:
        return CRITICAL, "revisar arquivo, proprietário ou permissões"
    return OK, "arquivo restrito ao root"


def disk(path):
    usage = shutil.disk_usage(path)
    percent = 100 * usage.used // usage.total
    return CRITICAL if percent >= 95 else REVIEW if percent >= 85 else OK, f"{percent}% ocupado"


def report(label, check, *args, failure=REVIEW):
    try:
        level, message = check(*args)
    except Exception:
        # Erros externos podem conter SQL, mensagens de clientes e credenciais.
        level, message = failure, "indisponível ou sem permissão"
    print(f"[{('OK', 'REVISAR', 'CRÍTICO')[level]}] {label} — {message}")
    return level


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--soc", action="store_true", help="detalhar saúde, ingestão e avaliação passiva dos filtros")
    if parser.parse_args().soc:
        return max(report("Saúde", health, failure=CRITICAL), report("Avisos", health_alerts),
                   report("Ingestão", ingestion), report("F2", queue, "f2"), report("F4", queue, "f4"),
                   report("Filtros", filters), report("orbymon-filter-rules.timer", unit, "orbymon-filter-rules.timer"),
                   report("Serviço de filtros", filter_service), report("Módulos SOC", installed_modules),
                   report("Mitigação", mitigation, failure=CRITICAL))
    results = [report("MariaDB", database, failure=CRITICAL), report("Privilégios SQL", privileges),
               report("Saúde", health, failure=CRITICAL), report("Filtros", filters),
               report("Mitigação", mitigation, failure=CRITICAL), report("ClickHouse", clickhouse),
               report("Spool", spool), report("Backups", backups, failure=CRITICAL)]
    for name in ("backup.key", "retention-archive.conf"):
        results.append(report(name, protected, name, failure=CRITICAL if name == "backup.key" else REVIEW))
    for name in ("f2", "f4"):
        results.append(report(name.upper(), queue, name))
    for name in ("mariadb.service", "orbymon-admin.service", "orbymon-health.timer", "orbymon-backup.timer",
                 "orbymon-filter-rules.timer", "orbymon-scan-watch.timer", "orbymon-udp-watch.timer",
                 "orbymon-behavior-watch.timer", "orbymon-behavior-long.timer"):
        results.append(report(name, unit, name))
    for path in ("/usr/bin/nfdump", "/usr/local/bin/nfdump", "/usr/bin/nfcapd", "/usr/local/bin/nfcapd",
                 "/opt/nfdump-1.7.11/bin/nfdump", "/opt/nfdump-1.8.1/bin/nfdump"):
        results.append(report(path, binary, path))
    for path in (DATA, "/var/lib/mysql", "/var/lib/clickhouse"):
        results.append(report(str(path), disk, path))
    print("Verificação local. Cópia externa e restauração exigem validação separada.")
    return max(results)


if __name__ == "__main__":
    raise SystemExit(main())
