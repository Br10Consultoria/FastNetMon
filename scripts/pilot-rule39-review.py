"""Triagem de leitura para a simulação 39 já instalada. Sem alteração no observador."""

import argparse
import hashlib
import inspect
import json
import os
import re
import runpy
import subprocess
import sys
from ipaddress import ip_address
from pathlib import Path

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE / "pilot-rule39.py"))
ROOT, BOARD = base["ROOT"], base["BOARD"]
require = base["require"]
V1 = "be7fbc7a40426a4a3e3b65d5b5cbe39759bd58b1332c051d2fe2eb6eaf97d1e5"
WORKER = "27e3dd18dab522e8dfc1ef565c292ebfa87655cc56fbc2bccaab1527eaca774f"

# Horários em UTC sem conversão pelo fuso da sessão. Não somar destinos ou
# registros em janelas sobrepostas. As marcas históricas são uma amostra.
START = "TIMESTAMPADD(SECOND,$__unixEpochFrom(),'1970-01-01')"
END = "TIMESTAMPADD(SECOND,$__unixEpochTo(),'1970-01-01')"
RISK = f"""WITH history39 AS (
 SELECT s.*,w.replay,GREATEST(pps1,pps2,pps3) AS peak,
 SUM(COALESCE(is_new,0)) OVER (PARTITION BY origin_id
 ORDER BY TIMESTAMPDIFF(SECOND,'1970-01-01',s.stamp)
 RANGE BETWEEN 86399 PRECEDING AND CURRENT ROW) AS starts24
 FROM orby_shadow39_source s JOIN orby_shadow39_window w ON s.stamp=w.stamp
 WHERE w.status='ok' AND s.stamp>={START}-INTERVAL 1 DAY AND s.stamp<{END}
), scored39 AS (
 SELECT history39.*,30+
 CASE WHEN external_count>=100 THEN 35 WHEN external_count>=50 THEN 25
      WHEN external_count>=20 THEN 15 ELSE 0 END+
 CASE WHEN peak>=1000 THEN 20 WHEN peak>=600 THEN 10 ELSE 0 END+
 CASE WHEN starts24>=3 THEN 15 WHEN starts24>=2 THEN 10 ELSE 0 END AS score
 FROM history39 WHERE stamp>={START}
), risk39 AS (
 SELECT scored39.*,CASE WHEN score>=90 THEN 'Crítico' WHEN score>=70 THEN 'Alto'
 WHEN score>=50 THEN 'Suspeito' ELSE 'Atenção' END AS grade FROM scored39
)
"""
SUMMARY = (
    RISK
    + """SELECT origin_id AS Código, scope AS Escopo, MAX(score) AS `Risco máx.`,
 SUM(score>=70) AS `Janelas ≥70`,COUNT(*) AS Janelas,SUM(is_new) AS Inícios,
 MAX(external_count) AS `Externos máx.`,MAX(peak) AS `PPS máx.`,
 CAST(MAX(stamp) AS CHAR) AS `Última UTC`
 FROM risk39 GROUP BY origin_id,scope ORDER BY MAX(score) DESC,MAX(stamp) DESC LIMIT 100"""
)
DETAIL = (
    RISK
    + """SELECT CAST(stamp AS CHAR) AS UTC,origin_id AS Código,grade AS Triagem,
 score AS Pontos,scope AS Escopo,starts24 AS `Inícios 24h`,external_count AS Externos,
 peak AS PPS,replies AS `Retorno potencial`,nat_status AS A10,
 IF(replay=1,'Histórico','Contínuo') AS Amostra,priority AS `Triagem v1`,
 records23 AS `Reg. 23`,records2323 AS `Reg. 2323`,mapped AS Mapas,
 inside_count AS `Internos na amostra`,destinations AS Destinos,
 pps1 AS `PPS −2`,pps2 AS `PPS −1`,pps3 AS `PPS final`
 FROM risk39 ORDER BY stamp DESC,score DESC LIMIT 200"""
)


def dashboard(original):
    require(hashlib.sha256(original).hexdigest() == V1, "Painel base incompatível")
    board = json.loads(original)
    board["version"] += 1
    intro = board["panels"][0]["options"]
    intro["content"] += (
        "\n\n**Triagem v2** · Código pseudônimo por IP. Prioridade experimental por persistência, destinos externos, pico e recorrência. Somente janelas válidas nas duas tabelas finais. Escopo e retorno não alteram a pontuação."
    )
    for panel, sql in zip(board["panels"][-2:], (SUMMARY, DETAIL), strict=True):
        panel["targets"][0]["rawSql"] = sql
        panel["description"] += (
            " Base 30. Externos 20/50/100 somam 15/25/35. Pico 600/1000 PPS soma 10/20. Dois ou três inícios observados em 24h somam 10/15. Histórico parcial. Pontos não representam probabilidade de infecção."
        )
    board["panels"][-2]["title"] = "Risco por origem • triagem v2"
    board["panels"][-1]["title"] = "Evidências por janela • triagem v2"
    return (json.dumps(board, ensure_ascii=False, indent=2) + "\n").encode()


def deploy(mode):
    original = (HERE / "rule39-dashboard.json").read_bytes()
    updated = dashboard(original)
    paths = [ROOT / "rule39-dashboard.json", BOARD]
    old = {}
    for p in paths:
        require(p.resolve() == p and p.is_file(), "Caminho inesperado " + str(p))
        old[p] = p.read_bytes()
        require(old[p] in (original, updated), "Alteração local preservada " + str(p))
    if mode == "check":
        print("Painel compatível")
        return
    desired = original if mode == "rollback" else updated
    changed = []
    try:
        for p in paths:
            if old[p] != desired:
                base["publish"](p, desired, 0o644)
                changed.append(p)
            require(p.read_bytes() == desired, "Falha de verificação")
    except BaseException:
        for p in reversed(changed):
            base["publish"](p, old[p], 0o644)
        raise
    print(
        "Arquivos conferidos", mode, "painel v1" if mode == "rollback" else "painel v2"
    )


def local_read():
    # Executada exclusivamente pelo usuário orbymon. Saída capturada pelo pai.
    import hmac
    import json
    import os
    import sys
    from datetime import datetime, timedelta

    if os.geteuid() == 0:
        raise SystemExit(1)
    sys.path[:0] = ["/usr/local/lib/orbyflow-rule39-v1", "/opt/orbymon/src"]
    import rule39_shadow as w

    from fmn_filters import bidir_config as cfg
    from fmn_filters import filter_rules as filters

    req = json.load(sys.stdin)
    key = bytes.fromhex(req["key"])
    config = cfg.read_config("/etc/orbymon/bidir.json")
    if config["source"] != "huawei" or [w.version(p) for p in w.READERS] != [
        (1, 7, 11),
        (1, 8, 1),
    ]:
        raise SystemExit(1)
    table = filters.fq.macros(config, cfg.load_profile(config))
    expr = filters.edge_filter(filters.fq.expand(w.RULE, table), "out", config)
    for stamp, pps in req["cases"]:
        end = datetime.fromisoformat(stamp)
        files = filters.minute_files(
            w.FOLDER, end - 2 * w.MIN, end + w.MIN + timedelta(seconds=filters.SETTLE)
        )
        try:
            rows = [
                w.minute([w.FOLDER / n for n in files.get(end - i * w.MIN, [])], expr)
                for i in (2, 1, 0)
            ]
        except w.Gap:
            continue
        ranks, same, _ = w.compare(rows)
        matching = [
            s
            for s in same
            if hmac.compare_digest(
                hmac.digest(key, s.encode(), "sha256").hex()[:20], req["alias"]
            )
            and [round(r[s] / 60, 2) for r in ranks] == pps
        ]
        if len(matching) == 1:
            print(json.dumps([stamp, matching[0]]))
            return
    raise SystemExit(2)


def locate(c, alias):
    require(
        sys.stdout.isatty() and re.fullmatch("[0-9a-f]{20}", alias),
        "Use um terminal local e o código de 20 caracteres",
    )
    c.execute(
        """SELECT s.stamp,pps1,pps2,pps3 FROM orby_shadow39_source s JOIN orby_shadow39_window w USING(stamp)
    WHERE origin_id=%s AND w.status='ok' ORDER BY s.stamp DESC LIMIT 3""",
        (alias,),
    )
    cases = [[str(t), list(pps)] for t, *pps in c.fetchall()]
    require(cases, "Código sem janela válida")
    p = subprocess.run(
        [
            "runuser",
            "-u",
            "orbymon",
            "--",
            "env",
            "-i",
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "LANG=C.UTF-8",
            base["PY"],
            "-IB",
            "-c",
            inspect.getsource(local_read) + "\nlocal_read()",
        ],
        input=json.dumps(
            {"key": (ROOT / "key").read_text(), "alias": alias, "cases": cases}
        ),
        check=False,
        text=True,
        capture_output=True,
        timeout=60,
        cwd="/opt/orbymon",
    )
    require(
        p.returncode == 0,
        "Sem confirmação. Confira retenção Huawei, cobertura e leitores.",
    )
    stamp, ip = json.loads(p.stdout)
    require(stamp in [v[0] for v in cases], "Janela divergente")
    print("IP observado na borda", ip_address(ip), "fim da janela UTC", stamp)


def main():
    import pymysql

    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["check", "apply", "report", "rollback", "ip"])
    parser.add_argument("alias", nargs="?", default="")
    args = parser.parse_args()
    require(os.geteuid() == 0, "Execute como root")
    require(
        hashlib.sha256((ROOT / "rule39_shadow.py").read_bytes()).hexdigest() == WORKER,
        "Versão do monitor divergente",
    )
    if args.mode == "rollback":
        deploy("rollback")
        return
    with (
        pymysql.connect(
            unix_socket="/run/mysqld/mysqld.sock",
            user="root",
            database="orbymon",
            charset="utf8mb4",
            autocommit=True,
            read_timeout=10,
        ) as db,
        db.cursor() as c,
    ):
        c.execute(
            "SET SESSION time_zone='+00:00',max_statement_time=6,lock_wait_timeout=3"
        )
        c.execute("START TRANSACTION READ ONLY")
        if args.mode == "ip":
            locate(c, args.alias)
            return
        for sql in (SUMMARY, DETAIL):
            c.execute(
                sql.replace("$__unixEpochFrom()", "UNIX_TIMESTAMP()-172800").replace(
                    "$__unixEpochTo()", "UNIX_TIMESTAMP()"
                )
            )
            rows = c.fetchall()
            print(" | ".join(x[0] for x in c.description))
            for row in rows[:5]:
                print(*row, sep=" | ")
            if not rows:
                print("Sem evidências válidas nas últimas 48h")
        if args.mode in ("check", "apply"):
            deploy(args.mode)


if __name__ == "__main__":
    main()
