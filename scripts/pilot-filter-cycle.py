"""Primeira rodada do piloto. Apenas amostras e estado inicial, em uma única transação."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys

from fmn_filters import bidir_config, filter_rules as filters, nfdump_compat as nf, mysql_sink

MINUTES = 5
RULE_COUNT = 18
READER = "/usr/local/bin/nfdump"


class Stop(Exception):
    pass


def fresh_rules(cur, lock=False):
    if lock:
        cur.execute("SELECT id FROM orby_filter_rules WHERE enabled=1 LOCK IN SHARE MODE")
        cur.fetchall()
    rules = filters.load_rules(cur)
    if len(rules) != RULE_COUNT:
        raise Stop("Quantidade de regras diferente das 18 esperadas.")
    cur.execute("""SELECT
        EXISTS(SELECT 1 FROM orby_filter_rule_state s JOIN orby_filter_rules r ON r.id=s.rule_id WHERE r.enabled=1),
        EXISTS(SELECT 1 FROM orby_filter_rule_samples s JOIN orby_filter_rules r ON r.id=s.rule_id WHERE r.enabled=1),
        EXISTS(SELECT 1 FROM orby_filter_incidents WHERE status<>'resolved')""")
    if any(cur.fetchone()):
        raise Stop("Estado, histórico ou incidente já existente. Preservado. Não repetir a carga inicial.")
    cur.execute("""SELECT COUNT(*) FROM orby_health WHERE check_key='filter_rules' AND status='unknown'
                   AND updated_at BETWEEN UTC_TIMESTAMP()-INTERVAL 5 MINUTE AND UTC_TIMESTAMP()""")
    if cur.fetchone()[0] != 1:
        raise Stop("Saúde ainda não confirmou o timer desabilitado.")
    return rules


def capture(folder, end):
    start = end - timedelta(minutes=MINUTES)
    files = filters.minute_files(folder, start, end + timedelta(seconds=filters.SETTLE))
    expected = [start + timedelta(minutes=i) for i in range(MINUTES)]
    if list(files) != expected or any(len(pair) != 2 for pair in files.values()):
        raise Stop("Cobertura incompleta. Esperados dois arquivos de 30 s por minuto.")
    names = [name for pair in files.values() for name in pair]
    if names != sorted(names) or any((folder / name).is_symlink() for name in names):
        raise Stop("Sequência de arquivos inesperada.")
    return files, [nf.reader_identity(folder / name) for name in names], nf.reader_identity(READER)


def evaluate(cfg, profile, folder, rules, end):
    table = filters.fq.macros(cfg, profile)
    before = capture(folder, end)
    batch = {}
    for rule in rules:
        rid, definition = rule["id"], rule["definition"]
        points = filters.simulate(folder, rule["expr"], definition, table, end, MINUTES,
                                  direction=rule["direction"], cfg=cfg, available_minutes=before[0])
        if [p["t"] for p in points] != list(before[0]):
            raise Stop(f"Regra {rid} incompleta.")
        # Nenhuma transição parcial ou incidente omitido ao entregar a próxima janela ao serviço.
        if any(p["matched"] for p in points):
            raise Stop(f"Regra {rid} atingiu condição. Revisar no fluxo normal, sem gravar o lote.")
        batch[rid] = points
    if capture(folder, end) != before or not any(p["flows"] for rows in batch.values() for p in rows):
        raise Stop("Arquivos ou leitor mudaram, ou não houve medição positiva.")
    return batch


def record(db, rules, batch):
    """Só INSERT. Conflitos e falhas revertem a rodada, sem limpeza de dados anteriores."""
    try:
        with db.cursor() as cur:
            cur.execute("SET SESSION innodb_lock_wait_timeout=5")
            cur.execute("START TRANSACTION")
            if fresh_rules(cur, lock=True) != rules or set(batch) != {rule["id"] for rule in rules}:
                raise Stop("Regras alteradas durante a medição.")
            for rid, points in batch.items():
                if len(points) != MINUTES or any(p["matched"] for p in points):
                    raise Stop("Lote incompleto ou com condição atingida.")
                cur.executemany("""INSERT INTO orby_filter_rule_samples
                    (rule_id,bucket_utc,bps,pps,flows,bpp,matched,threshold,top_key)
                    VALUES (%s,%s,%s,%s,%s,%s,0,%s,%s)""",
                    [(rid, p["t"], p["bps"], p["pps"], p["flows"], p["bpp"], p["limit"], p["key"][:64])
                     for p in points])
                last = points[-1]
                cur.execute("""INSERT INTO orby_filter_rule_state
                    (rule_id,last_bucket,streak,status,last_bps,last_pps,last_flows,last_error)
                    VALUES (%s,%s,0,'normal',%s,%s,%s,'')""",
                    (rid, last["t"], last["bps"], last["pps"], last["flows"]))
        db.commit()
    except BaseException:
        db.rollback()
        raise


def main():
    os.environ.pop("ORBYMON_QUERY_CACHE_DIR", None)
    os.environ.pop("ORBYMON_QUERY_SLOTS_DIR", None)
    if (os.geteuid() == 0 or os.environ.get("ORBYMON_DB_HOST") != "127.0.0.1"
            or os.environ.get("ORBYMON_DB_PORT", "3306") != "3306"
            or os.environ.get("ORBYMON_DB_NAME") != "orbymon"
            or os.environ.get("ORBYMON_DB_USER") != "orbymon_writer"):
        raise Stop("Conta ou banco fora do perfil do piloto.")
    if nf.version(READER) != (1, 7, 11):
        raise Stop("Leitor de produção diferente do 1.7.11.")
    filters.fq.NFDUMP = READER
    cfg = bidir_config.read_config("/etc/orbymon/bidir.json")
    if cfg["source"] != "huawei":
        raise Stop("Fonte diferente do piloto.")
    with mysql_sink.connection_from_env() as db:
        with db.cursor() as cur:
            cur.execute("START TRANSACTION READ ONLY")
            cur.execute("SELECT CURRENT_USER(),UTC_TIMESTAMP()")
            user, now = cur.fetchone()
            if user != "orbymon_writer@127.0.0.1":
                raise Stop("Identidade SQL inesperada.")
            rules = fresh_rules(cur)
        db.rollback()
        end = now.replace(second=0, microsecond=0) - timedelta(minutes=2)
        batch = evaluate(cfg, bidir_config.load_profile(cfg), Path("/var/lib/orbymon/flows/huawei"), rules, end)
        if abs((datetime.now(timezone.utc).replace(tzinfo=None) - now).total_seconds()) > 90:
            raise Stop("Relógios divergentes ou medição lenta.")
        print(f"Até {end} UTC (exclusivo). {len(batch)} regras, {MINUTES} minutos, leitor 1.7.11.")
        record(db, rules, batch)
    print("Transação confirmada. Sem envio, incidente, mitigação ou alteração de timer.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit(str(exc))
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Falha na rodada ({type(exc).__name__}, código {code}). Confira o banco antes de repetir.")
