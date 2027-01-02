"""Grafana 39 v3. Enriquece as janelas validadas sem tocar nos coletores."""

import argparse
import csv
import fcntl
import hashlib
import hmac
import io
import json
import os
import runpy
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path("/usr/local/lib/orbyflow-rule39-v1")
NAME = "pilot-rule39-live.py"
BROKEN_D54A485 = "2a1d10295ac1f5cfecd4e9ee5059c3f7959d89fa9a899011cc9538ba64d2310d"
UNIT = "orbyflow-rule39-live"
SYSTEM = Path("/etc/systemd/system")
TABLE = "orby_shadow39_live"
ACCOUNT = "'orbymon_grafana'@'127.0.0.1'"
SERVICE = f"""[Unit]
Description=OrbyFlow - IP e banda da simulacao 39
After=mariadb.service
[Service]
Type=oneshot
ExecStart=/opt/orbymon/.venv/bin/python -IBu {ROOT}/{NAME} sample
Nice=15
IOSchedulingClass=idle
TimeoutStartSec=220
MemoryMax=384M
ProtectHome=true
ProtectSystem=full
PrivateTmp=true
"""
TIMER = """[Unit]
Description=OrbyFlow - atualizar evidencias 39
[Timer]
OnCalendar=*-*-* *:01/5:30 UTC
AccuracySec=5s
Persistent=true
[Install]
WantedBy=timers.target
"""
FMT = "csv:%sa,%da,%dp,%ipkt,%ibyt"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def decode(text, reverse=False):
    rows = csv.reader(io.StringIO(text), strict=True)
    if reverse or next(rows, None) != [
        "srcAddr",
        "dstAddr",
        "dstPort",
        "inPackets",
        "inBytes",
    ]:
        raise ValueError("formato")
    out = Counter()
    for row in rows:
        if not row:
            continue
        if row == ["No matching flows"] and not out and not any(rows):
            return out
        s, d, port, pkts, size = row
        port, pkts, size = int(port), int(pkts), int(size)
        if port not in (23, 2323) or min(pkts, size) < 0:
            raise ValueError("registro")
        out[str(ip_address(s)), str(ip_address(d)), port, pkts, size] += 1
    if not out:
        raise ValueError("vazio")
    return out


def summarize(window, key, alias, expected):
    # Somente eventos em que o mesmo IP reproduz os três PPS e as contagens por porta.
    sources = {
        r[0]
        for r in window[-1]
        if hmac.compare_digest(
            hmac.digest(key, r[0].encode(), "sha256").hex()[:20], alias
        )
    }
    if len(sources) != 1:
        return []
    ip = sources.pop()
    totals = Counter()
    rates = []
    for minute in window:
        packets = 0
        for (s, _, p, n, _size), count in minute.items():
            if s == ip:
                totals[p] += count
                packets += n * count
        rates.append(round(packets / 60, 2))
    if [*rates, totals[23], totals[2323]] != expected:
        return []
    result = []
    for port in (23, 2323):
        hits = [
            (d, n, b, count)
            for (s, d, p, n, b), count in window[-1].items()
            if s == ip and p == port
        ]
        if hits:
            result.append(
                [
                    ip,
                    port,
                    sum(n * c for _, n, _, c in hits),
                    sum(b * c for _, _, b, c in hits),
                    len({d for d, _, _, _ in hits}),
                    sum(c for _, _, _, c in hits),
                ]
            )
    return result


def worker():
    require(os.geteuid() != 0, "Use o leitor sem privilégios")
    sys.path[:0] = [str(ROOT), "/opt/orbymon/src"]
    import rule39_shadow as w

    from fmn_filters import bidir_config as cfg
    from fmn_filters import filter_rules as filters

    config = cfg.read_config("/etc/orbymon/bidir.json")
    require(
        config["source"] == "huawei"
        and [w.version(p) for p in w.READERS] == [(1, 7, 11), (1, 8, 1)],
        "Perfil divergente",
    )
    paths = (*w.READERS, "/etc/orbymon/bidir.json", config["cgnat_profile_path"])
    identities = [w.reader_identity(p) for p in paths]
    expr = filters.edge_filter(
        filters.fq.expand(w.RULE, filters.fq.macros(config, cfg.load_profile(config))),
        "out",
        config,
    )
    # Este subprocesso usa o leitor de paridade da v1 com colunas de bytes.
    w.FORMAT, w.decode = FMT, decode
    req = json.load(sys.stdin)
    key = bytes.fromhex(req["key"])
    stamps = [datetime.fromisoformat(r[0]) for r in req["jobs"]]
    files = filters.minute_files(
        w.FOLDER,
        min(stamps) - 2 * w.MIN,
        max(stamps) + w.MIN + timedelta(seconds=filters.SETTLE),
    )
    cache = {}
    output = []
    for end, (_, alias, *expected) in zip(stamps, req["jobs"], strict=True):
        times = [end - i * w.MIN for i in (2, 1, 0)]
        cache = {t: v for t, v in cache.items() if t in times}
        try:
            for t in times:
                if t not in cache:
                    cache[t] = w.minute([w.FOLDER / f for f in files.get(t, [])], expr)
            result = summarize([cache[t] for t in times], key, alias, expected)
            output.append(result or "divergencia")
        except w.Gap as e:
            output.append(str(e))
        except (ValueError, OSError, csv.Error, subprocess.TimeoutExpired):
            output.append("leitura")
    require(identities == [w.reader_identity(p) for p in paths], "Perfil alterado")
    print(json.dumps(output))


def setup(c):
    c.execute(f"""CREATE TABLE IF NOT EXISTS {TABLE} (
      stamp DATETIME NOT NULL,origin_id CHAR(20) NOT NULL,port SMALLINT UNSIGNED NOT NULL,
      ip VARCHAR(45),packets BIGINT UNSIGNED,octets BIGINT UNSIGNED,targets INT UNSIGNED,
      records INT UNSIGNED,state VARCHAR(24),checked DATETIME,PRIMARY KEY(stamp,origin_id,port),
      INDEX by_origin(origin_id)) ENGINE=InnoDB COMMENT='rule39-live-v3'""")
    owned(c)


def owned(c):
    c.execute(
        "SELECT TABLE_COMMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s",
        (TABLE,),
    )
    require(c.fetchone() == ("rule39-live-v3",), "Tabela v3 inesperada")


def save(db, c, job, rows):
    stamp, alias, *expected = job
    if isinstance(rows, str):
        require(
            rows
            in (
                "arquivo",
                "cobertura",
                "rotacao",
                "leitores",
                "divergencia",
                "leitura",
                "nfdump",
            ),
            "Falha inesperada",
        )
        values = [[0, None, None, None, None, None, rows]]
    else:
        require(
            1 <= len(rows) <= 2
            and round(sum(r[2] for r in rows) / 60, 2) == expected[2],
            "PPS divergente",
        )
        values = []
        for ip, port, n, b, d, k in rows:
            require(
                port in (23, 2323)
                and all(type(x) is int and x >= 0 for x in (n, b, d, k)),
                "Contagem inválida",
            )
            values.append([port, str(ip_address(ip)), n, b, d, k, "ok"])
    db.begin()
    try:
        c.execute(
            f"DELETE FROM {TABLE} WHERE stamp=%s AND origin_id=%s", (stamp, alias)
        )
        for row in values:
            c.execute(
                f"INSERT INTO {TABLE} VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP())",
                (stamp, alias, *row),
            )
        db.commit()
    except BaseException:
        db.rollback()
        raise


def sample(db, c):
    owned(c)
    c.execute(f"DELETE FROM {TABLE} WHERE stamp<UTC_TIMESTAMP()-INTERVAL 14 DAY")
    c.execute(f"""SELECT s.stamp,s.origin_id,pps1,pps2,pps3,records23,records2323
      FROM orby_shadow39_source s JOIN orby_shadow39_window w USING(stamp)
      LEFT JOIN {TABLE} l ON s.stamp=l.stamp AND s.origin_id=l.origin_id
      WHERE w.status='ok' AND s.stamp>=UTC_TIMESTAMP()-INTERVAL 14 DAY AND
      (l.stamp IS NULL OR (l.port=0 AND l.checked<UTC_TIMESTAMP()-INTERVAL 1 HOUR
        AND l.state NOT IN ('arquivo','cobertura')))
      ORDER BY l.stamp IS NULL DESC,s.stamp DESC LIMIT 32""")
    jobs = [[str(t), *r] for t, *r in c.fetchall()]
    if not jobs:
        print("Sem novas janelas elegíveis")
        return
    p = subprocess.run(
        [
            "runuser",
            "-u",
            "orbymon",
            "--",
            "env",
            "-i",
            "LANG=C.UTF-8",
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "/opt/orbymon/.venv/bin/python",
            "-IBu",
            str(ROOT / NAME),
            "worker",
        ],
        input=json.dumps({"key": (ROOT / "key").read_text(), "jobs": jobs}),
        cwd="/opt/orbymon",
        timeout=190,
        text=True,
        capture_output=True,
        check=False,
    )
    if p.returncode:
        # Somente a classe do erro. O stderr pode incluir endereços ou configuração.
        kind = (
            p.stderr.strip().splitlines()[-1].split(":", 1)[0]
            if p.stderr.strip()
            else ""
        )
        if kind not in {
            "AttributeError",
            "OSError",
            "ImportError",
            "ModuleNotFoundError",
            "PermissionError",
            "FileNotFoundError",
            "RuntimeError",
            "ValueError",
            "KeyError",
            "TypeError",
            "TimeoutExpired",
            "CalledProcessError",
        }:
            kind = "erro local"
        raise RuntimeError(f"Falha no leitor Huawei v3 ({kind}, saída {p.returncode})")
    results = json.loads(p.stdout)
    require(len(results) == len(jobs), "Resultado incompleto")
    for job, rows in zip(jobs, results, strict=True):
        save(db, c, job, rows)
    print(
        "Janelas processadas",
        dict(Counter(r if isinstance(r, str) else "ok" for r in results)),
    )


def dashboard(v, old):
    board = json.loads(old)
    board["version"] = 3
    panels = board["panels"]
    panels[0]["options"]["content"] = (
        "**TCP 23 e 2323 de saída** · SYN sem ACK · IP observado na borda. Taxas estimadas pelo Huawei, por porta no minuto final da janela persistente. Horário da Bahia (UTC−3). IP compartilhado pode representar vários dispositivos."
    )
    panels[0]["gridPos"]["h"] = 3
    for p in panels[1:]:
        p["gridPos"]["y"] += 10
    panel = json.loads(json.dumps(panels[5]))
    panel.update(
        id=10,
        title="Regra 39 • IP de origem e tráfego por porta no minuto final",
        gridPos={"x": 0, "y": 3, "w": 24, "h": 11},
        description="Até 500 linhas. Cada linha mostra uma porta no minuto final de uma janela válida de três minutos. Risco calculado na janela inteira. Destinos distintos por porta. Campos vazios indicam dados indisponíveis. Dados identificados por até 14 dias.",
    )
    sql = (
        v["RISK"]
        + f"""SELECT CAST(r.stamp-INTERVAL 3 HOUR AS CHAR) AS `Hora Bahia`,
    l.ip AS `IP de origem`,CONCAT('TCP ',NULLIF(l.port,0)) AS `Porta destino`,
    ROUND(l.packets/60,2) AS PPS,ROUND(l.octets*8.0/60000000,4) AS Mbps,
    l.targets AS Destinos,l.records AS Registros,r.score AS Risco,
    COALESCE(l.state,'pendente') AS Estado,CAST(r.stamp AS CHAR) AS UTC
    FROM risk39 r LEFT JOIN {TABLE} l ON l.stamp=r.stamp AND l.origin_id=r.origin_id
    ORDER BY r.stamp DESC,r.score DESC,l.port LIMIT 500"""
    )
    panel["targets"][0]["rawSql"] = sql
    fields = {
        "Hora Bahia": 180,
        "IP de origem": 205,
        "Porta destino": 128,
        "PPS": 96,
        "Mbps": 105,
        "Destinos": 95,
        "Registros": 96,
        "Risco": 75,
        "Estado": 115,
        "UTC": 180,
    }
    for field, width in fields.items():
        props = [{"id": "custom.width", "value": width}]
        if field in ("PPS", "Mbps"):
            props.append({"id": "decimals", "value": 2 if field == "PPS" else 4})
        panel["fieldConfig"]["overrides"].append(
            {"matcher": {"id": "byName", "options": field}, "properties": props}
        )
    # Um único IP por código confirmado permite agrupar sem multiplicar as janelas de duas portas.
    mapping = f""" LEFT JOIN (SELECT origin_id,MIN(ip) AS ip_confirmado FROM {TABLE}
         WHERE state='ok' GROUP BY origin_id HAVING COUNT(DISTINCT ip)=1) AS mapped39 USING(origin_id) """
    for item in panels[-2:]:
        target = item["targets"][0]
        target["rawSql"] = (
            target["rawSql"]
            .replace("FROM risk39 ", "FROM risk39 " + mapping)
            .replace(
                "origin_id AS Código",
                "ip_confirmado AS `IP de origem`,origin_id AS Código",
            )
            .replace(
                "GROUP BY origin_id,scope", "GROUP BY origin_id,scope,ip_confirmado"
            )
        )
        item["description"] += (
            " IP associado pelo código quando há um único endereço confirmado no histórico retido."
        )
        item["fieldConfig"]["overrides"].append(
            {
                "matcher": {"id": "byName", "options": "IP de origem"},
                "properties": [{"id": "custom.width", "value": 190}],
            }
        )
    panels.insert(1, panel)
    return (json.dumps(board, ensure_ascii=False, indent=2) + "\n").encode()


def verify(c):
    owned(c)
    c.execute(f"""SELECT state,COUNT(DISTINCT stamp,origin_id),MAX(stamp),MAX(ROUND(packets/60,2)),
      MAX(ROUND(octets*8.0/60000000,4)) FROM {TABLE} GROUP BY state""")
    print("Estado | janelas por origem | última UTC | máx PPS | máx Mbps")
    for row in c.fetchall():
        print(*row, sep=" | ")
    c.execute(f"""SELECT COUNT(*) FROM orby_shadow39_source s JOIN orby_shadow39_window w USING(stamp)
      WHERE w.status='ok' AND s.stamp>=UTC_TIMESTAMP()-INTERVAL 14 DAY AND NOT EXISTS
      (SELECT 1 FROM {TABLE} l WHERE l.stamp=s.stamp AND l.origin_id=s.origin_id)""")
    print("Pendentes", c.fetchone()[0])


def replaceable(path, data):
    if not os.path.lexists(path):
        return True
    require(
        path.resolve() == path and path.is_file(), "Caminho inesperado " + str(path)
    )
    current = path.read_bytes()
    if current == data:
        return False
    require(
        path == ROOT / NAME and hashlib.sha256(current).hexdigest() == BROKEN_D54A485,
        "Arquivo local diferente " + str(path),
    )
    return True


def deploy(mode, db, c):
    v = runpy.run_path(str(HERE / "pilot-rule39-review.py"))
    base = v["base"]
    publish, ctl = base["publish"], base["ctl"]
    require(
        ROOT.resolve() == ROOT and (ROOT / "key").is_file(),
        "Instale o monitor v1 primeiro",
    )
    require(
        hashlib.sha256((ROOT / "rule39_shadow.py").read_bytes()).hexdigest()
        == v["WORKER"],
        "Leitor incompatível",
    )
    old = v["dashboard"]((HERE / "rule39-dashboard.json").read_bytes())
    new = dashboard(v, old)
    boards = [ROOT / "rule39-dashboard.json", base["BOARD"]]
    files = {
        ROOT / NAME: (HERE / NAME).read_bytes(),
        SYSTEM / (UNIT + ".service"): SERVICE.encode(),
        SYSTEM / (UNIT + ".timer"): TIMER.encode(),
    }
    for path in boards:
        require(
            path.resolve() == path and path.read_bytes() in (old, new),
            "Requer painel v2 ou v3 original",
        )
    for path, data in files.items():
        if replaceable(path, data):
            require(mode != "verify", "Arquivo pendente " + str(path))
            if path == ROOT / NAME and path.exists():
                print("Versão d54a485 reconhecida. Correção do leitor pendente.")
    if mode == "rollback":
        owned(c)
        if (SYSTEM / (UNIT + ".timer")).exists():
            ctl("disable", "--now", UNIT + ".timer")
            ctl("stop", UNIT + ".service")
        for path in boards:
            publish(path, old, 0o644)
        c.execute(
            "SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND GRANTEE=%s AND PRIVILEGE_TYPE='SELECT'",
            (TABLE, ACCOUNT),
        )
        if c.fetchone()[0]:
            c.execute(f"REVOKE SELECT ON orbymon.{TABLE} FROM {ACCOUNT}")
        c.execute(f"DELETE FROM {TABLE}")
        print("V2 restaurada. Dados identificados auxiliares removidos.")
        return
    c.execute(
        "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_grafana' AND Host='127.0.0.1'"
    )
    require(c.fetchone() == (1,), "Conta Grafana ausente")
    c.execute("SELECT stamp,origin_id,pps3 FROM orby_shadow39_source LIMIT 1")
    c.fetchall()
    require(
        ctl("is-active", "orbyflow-rule39-shadow.timer") == "active", "Timer v1 inativo"
    )
    if mode == "check":
        print("Compatível. Sem alteração.")
        return
    if mode == "apply":
        setup(c)
    else:
        owned(c)
    sql = json.loads(new)["panels"][1]["targets"][0]["rawSql"]
    c.execute(
        sql.replace("$__unixEpochFrom()", "UNIX_TIMESTAMP()-172800").replace(
            "$__unixEpochTo()", "UNIX_TIMESTAMP()"
        )
    )
    c.fetchall()
    if mode == "verify":
        require(all(p.read_bytes() == new for p in boards), "Painel divergente")
        print("Agenda", ctl("is-active", UNIT + ".timer"))
        verify(c)
        return
    for path, data in files.items():
        if replaceable(path, data):
            publish(path, data, 0o644)
            require(path.read_bytes() == data, "Falha ao instalar " + str(path))
    sample(db, c)
    verify(c)
    c.execute(f"GRANT SELECT ON orbymon.{TABLE} TO {ACCOUNT}")
    ctl("daemon-reload")
    ctl("enable", "--now", UNIT + ".timer")
    require(ctl("is-active", UNIT + ".timer") == "active", "Agenda inativa")
    for path in boards:
        if path.read_bytes() != new:
            publish(path, new, 0o644)
    print("Painel v3 publicado. Agenda ativa.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode", choices=["worker", "sample", "check", "apply", "verify", "rollback"]
    )
    mode = parser.parse_args().mode
    if mode == "worker":
        worker()
        return
    require(os.geteuid() == 0, "Execute como root")
    import pymysql

    os.umask(0o077)
    lock = os.open(
        "/run/orbyflow-rule39-live.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600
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
        if mode == "sample":
            sample(db, c)
        else:
            deploy(mode, db, c)


if __name__ == "__main__":
    main()
