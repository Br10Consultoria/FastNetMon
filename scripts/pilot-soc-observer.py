"""Observação temporária em memória. Nenhuma rotina de persistência ou notificação."""
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys
import time

from fmn_filters import bidir_config, filter_rules as filters, mysql_sink, nfdump_compat as nf

READERS = ("/usr/local/bin/nfdump", "/opt/nfdump-1.8.1/bin/nfdump")
FOLDER = Path("/var/lib/orbymon/flows/huawei")
CONFIG = Path("/etc/orbymon/bidir.json")
STEP = timedelta(minutes=1)
DURATION = 8 * 24 * 60


class Stop(Exception):
    pass


def snapshot():
    with mysql_sink.connection_from_env(read_timeout=10) as db:
        with db.cursor() as cur:
            cur.execute("START TRANSACTION READ ONLY")
            cur.execute("SELECT CURRENT_USER(), UTC_TIMESTAMP()")
            user, now = cur.fetchone()
            if user != "orbymon_writer@127.0.0.1" or abs(
                    (datetime.now(timezone.utc).replace(tzinfo=None) - now).total_seconds()) > 2:
                raise Stop("Conta SQL ou relógio fora do perfil.")
            rules = filters.load_rules(cur)
            if len(rules) != 18:
                raise Stop("Quantidade de regras alterada.")
        db.rollback()
    return rules, now.replace(second=0, microsecond=0) - 3 * STEP


def pair(minute):
    files = filters.minute_files(FOLDER, minute, minute + STEP + timedelta(seconds=filters.SETTLE))
    names = files.get(minute, [])
    if len(names) != 2 or any((FOLDER / name).is_symlink() for name in names):
        raise Stop("Cobertura incompleta. Não preencher lacunas com zeros.")
    return names, [nf.reader_identity(FOLDER / name) for name in names]


def compare(rules, expressions, names):
    batch = {}
    try:
        for rule in rules:
            rid, d = rule["id"], rule["definition"]
            readings = []
            for binary in READERS:
                filters.fq.NFDUMP = binary
                readings.append(filters.measure(FOLDER, names, expressions[rid], timeout=10,
                                                per=d.get("per", "total"), metric=d["conditions"][0]["metric"]))
            if readings[0] != readings[1]:
                raise Stop(f"Divergência entre leitores na regra {rid}.")
            # A chave é comparada e descartada. O histórico guarda apenas métricas.
            batch[rid] = {k: readings[0][k] for k in ("bps", "pps", "flows", "bpp")}
    finally:
        filters.fq.NFDUMP = READERS[0]
    return batch


def assess(rule, minute, sample, past, streak):
    d = rule["definition"]
    avg = max([c["window"] for c in d["conditions"] if c["op"] in filters.AVG_OPS] or [0])
    days = filters.usual_days(d)
    history = [past[minute - n * STEP] for n in range(avg, 0, -1) if minute - n * STEP in past]
    width = filters.USUAL_SPAN // STEP
    daily = [minute - timedelta(days=k) + i * STEP for k in range(1, days + 1)
             for i in range(-width, width + 1)]
    usual = [dict(past[t], t=t) for t in daily if t in past]
    ready = all(filters._bound(c, history, usual, minute) is not None for c in d["conditions"])
    matched = filters.check(d, sample, history, usual, minute)
    streak = streak + 1 if matched else 0
    if avg or days:
        past[minute] = sample
        cutoff = minute - max(avg * STEP, timedelta(days=days) + filters.USUAL_SPAN if days else timedelta())
        while past and next(iter(past)) <= cutoff:
            past.popitem(last=False)
    return streak, ready, len(usual), len(daily)


def observe():
    os.environ.pop("ORBYMON_QUERY_CACHE_DIR", None)
    os.environ.pop("ORBYMON_QUERY_SLOTS_DIR", None)
    if (os.geteuid() == 0 or os.getenv("ORBYMON_DB_HOST") != "127.0.0.1"
            or os.getenv("ORBYMON_DB_PORT", "3306") != "3306" or os.getenv("ORBYMON_DB_NAME") != "orbymon"
            or os.getenv("ORBYMON_DB_USER") != "orbymon_writer"):
        raise Stop("Perfil do observador inválido.")
    cfg = bidir_config.read_config(str(CONFIG))
    paths = (*READERS, CONFIG, cfg["cgnat_profile_path"])
    identities = [nf.reader_identity(path) for path in paths]
    if cfg["source"] != "huawei" or [nf.version(p) for p in READERS] != [(1, 7, 11), (1, 8, 1)]:
        raise Stop("Fonte ou leitores fora do perfil.")
    table = filters.fq.macros(cfg, bidir_config.load_profile(cfg))
    rules, first = snapshot()
    expressions, past, streaks = {}, {}, {}
    for rule in rules:
        rid = rule["id"]
        filters.validate(rule["name"], rule["expr"], rule["definition"], rule["severity"], rule["direction"], table)
        expressions[rid] = filters.edge_filter(filters.fq.expand(rule["expr"], table), rule["direction"], cfg)
        past[rid], streaks[rid] = OrderedDict(), 0
    for index in range(DURATION):
        minute = first + index * STEP
        if index:
            target = (minute + 3 * STEP).replace(tzinfo=timezone.utc).timestamp() + 5
            time.sleep(max(0, target - time.time()))
            current, observed = snapshot()
            if current != rules or observed != minute:
                raise Stop("Regras alteradas ou perda de continuidade temporal.")
        before = pair(minute)
        batch = compare(rules, expressions, before[0])
        if pair(minute) != before or [nf.reader_identity(p) for p in paths] != identities:
            raise Stop("Arquivos, perfil ou leitores alterados.")
        pending, daily, crossed = [], [], []
        for rule in rules:
            rid = rule["id"]
            streaks[rid], ready, count, total = assess(rule, minute, batch[rid], past[rid], streaks[rid])
            if not ready:
                pending.append(rid)
            if total:
                daily.append(f"{rid}={count}/{total}")
            if streaks[rid] == rule["definition"]["consecutive"]:
                crossed.append(rid)
        print(f"SOC UTC={minute:%Y-%m-%dT%H:%M} ciclo={index+1} equivalentes=18/18 "
              f"com_fluxo={sum(v['flows'] > 0 for v in batch.values())} sem_limite={pending} "
              f"historico={','.join(daily)} sequencias={crossed}", flush=True)


if __name__ == "__main__":
    try:
        observe()
    except Stop as exc:
        sys.exit(f"SOC interrompido. {exc}")
    except Exception as exc:
        sys.exit(f"SOC interrompido. Falha {type(exc).__name__}.")
