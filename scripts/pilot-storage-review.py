"""Diagnóstico local de capacidade e dependências. Não executa a retenção."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import subprocess
import sys

GIB = 1024**3
TABLES = ("orby_ip_pairs_minute", "orby_flow_minute", "orby_traffic_minute",
          "orby_flow_ip_minute", "orby_flow_remote_5m")
PATHS = ("/", "/var/lib/mysql", "/var/lib/clickhouse", "/var/lib/orbymon/flows")
END = datetime(2027, 1, 6, 20, 19, tzinfo=timezone.utc)


def margin(u):
    # Mesmos dois limites de storage_policy.pressure, mantido o espaço reservado pelo FS.
    return min(u.free - min(100*GIB, u.total//5), u.free - .15*(u.used+u.free))


def disks():
    now = datetime.now(timezone.utc)
    print("UTC", now.isoformat(timespec="seconds"))
    seen = {}
    for path in PATHS:
        seen.setdefault(Path(path).stat().st_dev, []).append(path)
    healthy = True
    for paths in seen.values():
        u = shutil.disk_usage(paths[0])
        left = margin(u)/GIB
        print(", ".join(paths), f"usado={u.used/GIB:.3f} livre={u.free/GIB:.3f} margem={left:.3f} GiB")
        if left <= 0:
            healthy = False
            print("ALERTA limite de proteção atingido")
        elif "/var/lib/mysql" in paths:
            days = (END-now).total_seconds()/86400
            for rate in (25, 35, 45):
                print(f"Cenário {rate} GiB/dia, até proteção {24*left/rate:.1f} h")
            if days > 0:
                print(f"Até o fim previsto do SOC, crescimento líquido deve ficar abaixo de {left/days:.2f} GiB/dia")
    return healthy


def inventory(folder, pattern):
    if not folder.is_dir():
        raise FileNotFoundError
    files = {}
    for p in folder.rglob(pattern):
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 4*1024**2:
            continue
        files[str(p.relative_to(folder))] = p.read_text(errors="replace").lower()
    print(folder, len(files), "arquivos examinados")
    for table in TABLES:
        hits = sorted(name for name, data in files.items() if re.search(r'\b'+table+r'\b', data))
        print(table, len(hits), " ".join(hits) or "-")
    return bool(files)


def schedules():
    for timer in ("orbymon-history-retention", "orbymon-retention", "orbymon-storage-guard"):
        state = subprocess.run(["systemctl", "is-active", timer+".timer"],
                               capture_output=True, text=True, timeout=5)
        print(timer, state.stdout.strip() or "indisponível")
    for folder in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system",
                   "/etc/cron.d", "/etc/cron.daily", "/var/spool/cron/crontabs", "/etc/crontab"):
        root = Path(folder)
        if not root.exists():
            continue
        paths = [root] if root.is_file() else root.rglob("*")
        for p in paths:
            if p.is_symlink() or not p.is_file() or p.stat().st_size > 262144:
                continue
            if "systemd" in folder and p.suffix not in (".service", ".timer", ".conf"):
                continue
            if re.search(r"retencao-extra|orby_traffic_minute", p.read_text(errors="replace"), re.I):
                print("Referência de agenda a revisar", p)
    print("Busca textual de agendas locais, sem confirmação de execução indireta.")


def database(db):
    good = True
    with db.cursor() as c:
        c.execute("SET SESSION max_statement_time=3, lock_wait_timeout=2")
        c.execute("START TRANSACTION READ ONLY")
        try:
            for table in TABLES:
                c.execute("SELECT DATA_LENGTH,INDEX_LENGTH FROM information_schema.TABLES "
                          "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s", (table,))
                row = c.fetchone()
                if not row:
                    print(table, "ausente")
                    good = False
                    continue
                print(table, f"dados={row[0]/GIB:.3f} índices={row[1]/GIB:.3f} GiB")
                for source in ((None,) if table == "orby_traffic_minute" else ("huawei", "mikrotik")):
                    where = "" if source is None else " WHERE source=%s"
                    args = () if source is None else (source,)
                    edges = []
                    for order in ("ASC", "DESC"):
                        c.execute(f"SELECT bucket_utc,bucket_utc<UTC_TIMESTAMP()-INTERVAL 7 DAY "
                                  f"FROM {table} FORCE INDEX (PRIMARY){where} "
                                  f"ORDER BY bucket_utc {order} LIMIT 1", args)
                        edges.append(c.fetchone())
                    if edges[0]:
                        print(source or "geral", "UTC", edges[0][0], "até", edges[1][0],
                              "mais de 7 dias", "sim" if edges[0][1] else "não")
                    else:
                        print(source or "geral", "sem dados")
                for obj, column, schema in (("VIEWS","VIEW_DEFINITION","TABLE_SCHEMA"),
                                            ("EVENTS","EVENT_DEFINITION","EVENT_SCHEMA"),
                                            ("TRIGGERS","ACTION_STATEMENT","TRIGGER_SCHEMA"),
                                            ("ROUTINES","ROUTINE_DEFINITION","ROUTINE_SCHEMA")):
                    c.execute(f"SELECT COUNT(*) FROM information_schema.{obj} WHERE {schema}=DATABASE() "
                              f"AND LOCATE(%s,LOWER({column}))>0", (table,))
                    count = c.fetchone()[0]
                    if count:
                        print(table, obj, "referências", count)
        finally:
            db.rollback()
    return good


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--disk-only", action="store_true")
    args = parser.parse_args()
    if not disks():
        return 3
    if args.disk_only:
        return 0
    print("Referências literais em disco, incluindo possíveis leituras ClickHouse. SQL dinâmico pode escapar.")
    good = inventory(Path("/opt/orbymon/src/fmn_filters"), "*.py")
    good &= inventory(Path("/var/lib/grafana/dashboards/orbymon"), "*.json")
    schedules()
    import pymysql
    db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", database="orbymon",
                         connect_timeout=4, read_timeout=6)
    try:
        good &= database(db)
    finally:
        db.close()
    return 0 if good else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("Diagnóstico incompleto", type(exc).__name__,
              exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-")
        sys.exit(1)
