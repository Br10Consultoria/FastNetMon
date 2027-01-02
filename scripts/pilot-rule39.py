"""Simulação isolada da regra 39 no piloto Huawei. Nenhuma alteração no detector ativo."""

import argparse
import fcntl
import json
import os
import re
import secrets
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path("/usr/local/lib/orbyflow-rule39-v1")
BOARD = Path("/var/lib/grafana/dashboards/orbymon/orbyflow-regra39.json")
PY = "/opt/orbymon/.venv/bin/python"
UNIT = "orbyflow-rule39-shadow"
SYSTEM = Path("/etc/systemd/system")
OBSERVER = "orbyflow-soc-observer.service"
RULE = "@src_rede and proto tcp and dst port in [23 2323] and flags S and not flags A"
MIN = timedelta(minutes=1)
# Fim inclusivo UTC das sequências fornecidas no diagnóstico do piloto.
CASES = {
    datetime.fromisoformat(day + " " + hm)
    for day, hours in [
        ("2026-12-31", "23:54"),
        ("2027-01-01", "00:04 00:29 00:41 00:46 14:54 15:00 15:04 15:54 16:28 18:43"),
        ("2027-01-02", "00:27 00:31 13:04"),
    ]
    for hm in hours.split()
}
TABLES = {
    "orby_shadow39_window": """stamp DATETIME PRIMARY KEY, replay TINYINT, observer_hit TINYINT,
        status VARCHAR(24), legacy TINYINT, persistent_count INT, opened INT,
        peak1 DOUBLE, peak2 DOUBLE, peak3 DOUBLE, checked DATETIME NOT NULL""",
    "orby_shadow39_source": """stamp DATETIME, origin_id CHAR(20), scope VARCHAR(32), priority VARCHAR(20),
        pps1 DOUBLE, pps2 DOUBLE, pps3 DOUBLE, destinations INT, external_count INT,
        records23 INT, records2323 INT, replies INT, nat_status VARCHAR(24),
        mapped INT, inside_count INT, is_new TINYINT, PRIMARY KEY(stamp,origin_id)""",
}
SERVICE = f"""[Unit]
Description=OrbyFlow - simulacao defensiva 39
ConditionPathExists=/usr/local/lib/orbyflow-rule39-v1/key
After=mariadb.service
[Service]
Type=oneshot
ExecCondition=/usr/bin/systemctl is-active --quiet orbyflow-soc-observer.service
ExecStart={PY} -IBu {ROOT}/pilot-rule39.py sample
Nice=15
IOSchedulingClass=idle
TimeoutStartSec=230
MemoryMax=384M
ProtectHome=true
ProtectSystem=full
PrivateTmp=true
"""
TIMER = """[Unit]
Description=OrbyFlow - persistencia individual em simulacao
[Timer]
OnCalendar=*-*-* *:04/5:30 UTC
AccuracySec=5s
Persistent=true
[Install]
WantedBy=timers.target
"""


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def ctl(*args):
    return subprocess.check_output(
        ["systemctl", "--no-pager", *args], text=True, timeout=40
    ).strip()


def check(c):
    c.execute(
        "SELECT expr,definition,direction,enabled FROM orby_filter_rules WHERE id=39"
    )
    row = c.fetchone()
    require(row and row[0] == RULE and row[2:] == ("out", 1), "Filtro 39 alterado")
    d = json.loads(row[1])
    require(
        d.get("per") == "srcip"
        and d["consecutive"] == 3
        and d["conditions"] == [{"metric": "pps", "op": "gt", "value": 200}],
        "Critérios da regra 39 mudaram",
    )
    c.execute(
        "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_grafana' AND Host='127.0.0.1'"
    )
    require(c.fetchone() == (1,), "Conta de leitura do Grafana ausente")
    for path in ("/usr/local/bin/nfdump", "/opt/nfdump-1.8.1/bin/nfdump"):
        require(os.access(path, os.X_OK), "Leitor ausente " + path)
    require(
        BOARD.parent.is_dir() and BOARD.parent.resolve() == BOARD.parent,
        "Catálogo inesperado",
    )
    require(ctl("is-active", OBSERVER) == "active", "Observador inativo")
    print("Perfil da regra 39 conferido. Simulação sem notificações.")


def init(c):
    for table, columns in TABLES.items():
        c.execute(
            f"CREATE TABLE IF NOT EXISTS {table} ({columns}) ENGINE=InnoDB COMMENT='shadow39-v1'"
        )
        c.execute(
            "SELECT TABLE_COMMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
            "AND TABLE_NAME=%s",
            (table,),
        )
        require(c.fetchone() == ("shadow39-v1",), "Tabela auxiliar inesperada")
        c.execute(f"GRANT SELECT ON orbymon.{table} TO 'orbymon_grafana'@'127.0.0.1'")


def observed():
    raw = subprocess.check_output(
        [
            "journalctl",
            "--no-pager",
            "-o",
            "cat",
            "-u",
            OBSERVER,
            "--since",
            "40 minutes ago",
            "--grep=^SOC ",
        ],
        text=True,
        timeout=12,
    )
    result = {}
    for line in raw.splitlines():
        m = re.fullmatch(
            r"SOC UTC=(\S+) ciclo=\d+ equivalentes=18/18 .* sequencias=\[([\d, ]*)\]",
            line,
        )
        if m:
            stamp = datetime.fromisoformat(m[1])
            result[stamp] = int(39 in [int(x) for x in m[2].split(",") if x.strip()])
    return result


def worker(times):
    args = [
        "runuser",
        "-u",
        "orbymon",
        "--",
        "env",
        "-i",
        "LANG=C.UTF-8",
        "PATH=/usr/local/bin:/usr/bin:/bin",
        PY,
        "-IBu",
        str(ROOT / "rule39_shadow.py"),
    ]
    request = {"times": [str(t) for t in times], "key": (ROOT / "key").read_text()}
    p = subprocess.run(
        args,
        check=False,
        cwd="/opt/orbymon",
        input=json.dumps(request),
        capture_output=True,
        text=True,
        timeout=200,
    )
    if p.returncode:
        # Não copiar dados da saída de nfdump nem endereços para o journal.
        reason = p.stderr.splitlines()[-1].split(":")[0] if p.stderr else "erro"
        raise RuntimeError(
            "Falha no leitor "
            + (reason if re.fullmatch("[A-Za-z]+Error", reason) else "local")
        )
    rows = [json.loads(line) for line in p.stdout.splitlines()]
    require(
        [r["stamp"] for r in rows] == list(map(str, sorted(times))),
        "Cobertura incompleta do worker",
    )
    return rows


def store(db, c, row, replay, hit):
    stamp = row["stamp"]
    status = row["status"]
    require(
        status
        in (
            "ok",
            "formato",
            "registro",
            "nfdump",
            "cobertura",
            "arquivo",
            "leitores",
            "rotacao",
            "leitura",
        ),
        "Estado inválido",
    )
    if status == "ok" and row["legacy"] is None:
        status = "sem_anterior"
    elif status == "ok" and hit != row["legacy"]:
        status = "nao_reproduzido"
    db.begin()
    try:
        c.execute("DELETE FROM orby_shadow39_source WHERE stamp=%s", (stamp,))
        c.execute(
            """REPLACE INTO orby_shadow39_window VALUES
                  (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP())""",
            (
                stamp,
                int(replay),
                hit,
                status,
                row.get("legacy"),
                row.get("persistent"),
                row.get("opened"),
                *row.get("peaks", [None] * 3),
            ),
        )
        for item in row.get("sources", []):
            require(
                re.fullmatch("[0-9a-f]{20}", item["alias"])
                and item["scope"]
                in (
                    "external",
                    "protected_fallback",
                    "explicit_dedicated",
                    "ipv6_protected",
                    "cgnat_pool",
                    "cgnat_private",
                    "infrastructure",
                )
                and item["level"] in ("prioritario", "persistente")
                and item["nat"]
                in (
                    "nao_aplicavel",
                    "indisponivel",
                    "incompleto",
                    "inconclusivo",
                    "divergente",
                    "falha",
                    "sem_mapa",
                    "parcial",
                    "concordante",
                ),
                "Valores inesperados",
            )
            values = (
                stamp,
                item["alias"],
                item["scope"],
                item["level"],
                *item["pps"],
                item["destinations"],
                item["external"],
                item["port23"],
                item["port2323"],
                item["returns"],
                item["nat"],
                item["mapped"],
                item["inside"],
                item["new"],
            )
            c.execute(
                "INSERT INTO orby_shadow39_source VALUES ("
                + ",".join(["%s"] * len(values))
                + ")",
                values,
            )
        db.commit()
    except BaseException:
        db.rollback()
        raise
    print(
        stamp,
        "UTC",
        status,
        "SOC",
        hit,
        "persistentes",
        row.get("persistent"),
        "inícios",
        row.get("opened"),
    )


def collect(db, c, replay):
    check(c)
    if replay:
        signals = {t: 1 for t in CASES}
    else:
        signals = observed()
        now = datetime.now(timezone.utc).replace(tzinfo=None, second=0, microsecond=0)
        require(
            signals and now - 7 * MIN <= max(signals) <= now,
            "Observador sem ciclos recentes",
        )
    c.execute(
        "SELECT stamp,status FROM orby_shadow39_window WHERE stamp>=%s", (min(signals),)
    )
    done = {
        s
        for s, state in c.fetchall()
        if state in ("ok", "nao_reproduzido", "sem_anterior")
    }
    times = sorted(signals.keys() - done)
    if not replay:
        times = [t for t in times if t not in CASES][-10:]
    if times:
        results = worker(times)
        for row in results:
            store(db, c, row, replay, signals[datetime.fromisoformat(row["stamp"])])
    c.execute(
        "DELETE FROM orby_shadow39_source WHERE stamp<UTC_TIMESTAMP()-INTERVAL 14 DAY "
        "AND stamp IN (SELECT stamp FROM orby_shadow39_window WHERE replay=0)"
    )
    c.execute(
        "DELETE FROM orby_shadow39_window WHERE replay=0 AND stamp<UTC_TIMESTAMP()-INTERVAL 14 DAY"
    )
    if times:
        if replay and all(r["status"] in ("cobertura", "arquivo") for r in results):
            print("Arquivos históricos indisponíveis. Acompanhe as próximas janelas.")
        else:
            require(
                any(r["status"] == "ok" for r in results),
                "Sem leitura válida. Verifique cobertura e leitores.",
            )


def report(c):
    c.execute("""SELECT stamp,status,legacy,persistent_count,opened,peak1,peak2,peak3
                 FROM orby_shadow39_window WHERE replay=1 ORDER BY stamp""")
    rows = c.fetchall()
    print(
        "Fim UTC, estado, marca reproduzida, origens persistentes, inícios, três picos acima do limite em PPS"
    )
    for row in rows:
        print(*row)
    valid = [r for r in rows if r[1] == "ok" and r[2] == 1]
    print(
        "Das 14 sequências, reproduzidas",
        len(valid),
        "mesma origem",
        sum(r[3] > 0 for r in valid),
        "alternância",
        sum(r[3] == 0 for r in valid),
        "inconclusivas",
        14 - len(valid),
    )
    c.execute("""SELECT scope,priority,nat_status,COUNT(*),COUNT(DISTINCT origin_id),
                 MAX(external_count),SUM(records23),SUM(records2323),MAX(inside_count)
                 FROM orby_shadow39_source GROUP BY scope,priority,nat_status""")
    print(
        "Escopo, triagem, A10, janelas por origem, origens distintas, máx. destinos externos, "
        "registros 23/2323, máx. internos na amostra"
    )
    for row in c.fetchall():
        print(*row)
    c.execute("""SELECT status,COUNT(*),SUM(observer_hit),SUM(persistent_count>0),SUM(opened)
                 FROM orby_shadow39_window WHERE replay=0 GROUP BY status""")
    for row in c.fetchall():
        print(
            "Contínuo: estado, minutos, marcas SOC, janelas persistentes, inícios individuais",
            *row,
        )


def publish(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)


def install(db, c):
    check(c)
    require(
        not any(
            os.path.lexists(p)
            for p in (
                ROOT,
                BOARD,
                SYSTEM / (UNIT + ".timer"),
                SYSTEM / (UNIT + ".service"),
            )
        ),
        "Instalação existente. Use report ou replay.",
    )
    before = ctl("show", OBSERVER, "-p", "InvocationID", "--value")
    require(before and ctl("is-active", OBSERVER) == "active", "Verifique o observador")
    init(c)
    ROOT.mkdir(parents=True, mode=0o755)
    ROOT.chmod(0o755)
    for name in ("pilot-rule39.py", "rule39_shadow.py", "rule39-dashboard.json"):
        publish(ROOT / name, (HERE / name).read_bytes(), 0o644)
    publish(ROOT / "key", secrets.token_hex(32).encode(), 0o600)
    collect(db, c, True)
    enable(c)
    require(
        before == ctl("show", OBSERVER, "-p", "InvocationID", "--value"),
        "Execução do SOC mudou",
    )


def enable(c):
    c.execute("SELECT COUNT(*) FROM orby_shadow39_window WHERE replay=1")
    require(c.fetchone()[0] == len(CASES), "Execute replay antes de habilitar")
    for path, data in [
        (BOARD, (ROOT / "rule39-dashboard.json").read_bytes()),
        (SYSTEM / (UNIT + ".service"), SERVICE.encode()),
        (SYSTEM / (UNIT + ".timer"), TIMER.encode()),
    ]:
        if os.path.lexists(path):
            require(
                not path.is_symlink() and path.read_bytes() == data,
                "Arquivo diferente " + path.name,
            )
        else:
            publish(path, data, 0o644)
    ctl("daemon-reload")
    ctl("enable", "--now", UNIT + ".timer")
    print("Agenda", ctl("is-active", UNIT + ".timer"))
    report(c)


def main():
    import pymysql

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode", choices=["check", "apply", "replay", "sample", "report"]
    )
    mode = parser.parse_args().mode
    require(os.geteuid() == 0, "Execute como root")
    os.umask(0o077)
    lock = os.open(
        "/run/orbyflow-rule39.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with (
        pymysql.connect(
            unix_socket="/run/mysqld/mysqld.sock",
            user="root",
            database="orbymon",
            autocommit=True,
            charset="utf8mb4",
            connect_timeout=5,
            read_timeout=10,
        ) as db,
        db.cursor() as c,
    ):
        c.execute(
            "SET SESSION time_zone='+00:00',max_statement_time=6,lock_wait_timeout=3,innodb_lock_wait_timeout=3"
        )
        if mode == "apply":
            install(db, c)
        elif mode == "check":
            check(c)
        elif mode == "report":
            report(c)
        elif mode == "replay":
            collect(db, c, True)
            enable(c)
        else:
            collect(db, c, False)


if __name__ == "__main__":
    main()
