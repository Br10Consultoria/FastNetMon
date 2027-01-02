"""Audita os contadores por minuto e arquivo Huawei sem ler as duas tabelas detalhadas InnoDB."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import json
import runpy
import time

HERE = Path(__file__).resolve().parent
reader = runpy.run_path(str(HERE/"pilot-storage-parity.py"))["clickhouse"]
policy = runpy.run_path(str(HERE/"pilot-storage-review.py"))
START = datetime(2026,12,29)
END = START+timedelta(days=1)
HOUR = timedelta(hours=1)
ZONE = ZoneInfo("America/Sao_Paulo")
SPECS = {
    "f2": ("orby_ip_ingested_files","pairs","orby_ip_pairs_minute","bucket_utc","flow_records,total_packets,total_bytes"),
    "f4": ("orby_flow_ingested_files","f4","flow_minute","bucket","flows,packets,bytes"),
}


def filename(t):
    return t.replace(tzinfo=timezone.utc).astimezone(ZONE).strftime("nfcapd.%Y%m%d%H%M%S")


def batches(db,kind,begin,end):
    table = SPECS[kind][0]
    with db.cursor() as c:
        c.execute("SET SESSION max_statement_time=5,lock_wait_timeout=2")
        c.execute("START TRANSACTION READ ONLY")
        try:
            # As tabelas podem ter collations diferentes. Cruzar pelo nome exato em memória.
            window = " WHERE source='huawei' AND file_name>=%s AND file_name<%s LIMIT 241"
            args = (filename(begin), filename(end))
            c.execute(f"SELECT file_name,file_size,file_mtime_ns FROM {table} FORCE INDEX (PRIMARY)"+window,args)
            files = c.fetchall()
            c.execute("SELECT file_name,token,state,delivery_version,row_count,minute_manifest,"
                      f"manifest_verified_at FROM orby_{kind}_outbox"+window,args)
            delivery = c.fetchall()
            if max(len(files),len(delivery))>240:
                raise ValueError("lote excedido")
            lookup = {row[0]:row[1:] for row in delivery}
            if len(lookup)!=len(delivery) or lookup.keys()-{row[0] for row in files}:
                raise ValueError("entrega sem checkpoint único")
            return [row+lookup.get(row[0],(None,)*6) for row in files]
        finally:
            db.rollback()


def expected(kind,rows,begin,end,*,window=None):
    lower, upper = window or (START, END)
    files = {filename(begin+timedelta(seconds=30*i)) for i in range(int((end-begin).total_seconds()/30))}
    seen = set()
    result = {}
    bad = 0
    for name,size,mtime,token,state,version,count,manifest,verified in rows:
        if (name in seen or name not in files or state!="delivered" or version!=2 or not verified
                or token!=f"{SPECS[kind][1]}:huawei:{name}:{size}:{mtime}" or not manifest):
            bad += 1
            continue
        seen.add(name)
        data = json.loads(manifest)
        if not isinstance(data,dict) or any(not isinstance(v,list) or len(v)!=6 or
                any(type(n) is not int for n in v) for v in data.values()) or sum(v[0] for v in data.values())!=count:
            bad += 1
            continue
        for stamp, values in data.items():
            minute = datetime.strptime(stamp,"%Y-%m-%d %H:%M:%S")
            if lower<=minute<upper:
                result[stamp,token] = tuple(values[:4])
    return result, len(files-seen), bad


def query(kind,begin,duration=HOUR):
    _,_,table,bucket,metrics = SPECS[kind]
    sums = ",".join(f"sum({m})" for m in metrics.split(","))
    return f"""SELECT toString({bucket},'UTC') AS stamp,{kind}_batch_token,count(),{sums}
        FROM orbyflow.{table} WHERE source='huawei'
        AND {bucket}>=toDateTime('{begin}','UTC') AND {bucket}<toDateTime('{begin+duration}','UTC')
        GROUP BY stamp,{kind}_batch_token LIMIT 10001"""


def compare(wanted, rows):
    if len(rows)>10000:
        raise ValueError("resultado truncado")
    actual = {(stamp,token):tuple(map(str,values)) for stamp,token,*values in rows}
    if len(actual)!=len(rows):
        raise ValueError("duplicidade")
    missing = len(wanted.keys()-actual.keys())
    extra = len(actual.keys()-wanted.keys())
    from decimal import Decimal
    mismatch = sum(tuple(map(Decimal,actual[k])) != wanted[k] for k in wanted.keys() & actual.keys())
    return missing,extra,mismatch


def audit(db, kind):
    # Margem para eventos futuros (5 min) e fluxos atrasados (4h + rotação).
    begin = START-timedelta(minutes=5)
    stop = END+timedelta(hours=4,minutes=5)
    blocks = [[] for _ in range(24)]
    gaps = invalid = 0
    while begin<stop:
        end = min(stop,begin+HOUR)
        data, missing, bad = expected(kind,batches(db,kind,begin,end),begin,end)
        gaps += missing
        invalid += bad
        for key,values in data.items():
            blocks[int(key[0][11:13])].append((key,values))
        begin = end
        time.sleep(.15)
    print(kind,"arquivos sem confirmação",gaps,"registros inválidos",invalid,flush=True)
    passed = 0
    for hour,block in enumerate(blocks):
        wanted = dict(block)
        minutes = len({stamp for stamp,_ in wanted})
        if minutes != 60 or len(wanted)!=len(block):
            print(kind,hour,"cobertura insuficiente",minutes,"minutos")
            continue
        result = compare(wanted,reader(query(kind,START+hour*HOUR)))
        if any(result):
            print(kind,hour,"ausentes, extras, divergentes",result,flush=True)
        else:
            passed += 1
        if hour%6==5:
            print(kind,"até",hour+1,"UTC, horas compatíveis",passed,flush=True)
        time.sleep(1)
    return passed==24 and not gaps and not invalid


def main():
    import pymysql
    if not policy["disks"]():
        return 3
    print("29/12/2026 UTC. Contagem de linhas, registros, pacotes e bytes por minuto e lote. Sem escrita.")
    db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock",user="root",database="orbymon",
                         connect_timeout=4,read_timeout=8,charset="utf8mb4")
    try:
        results = [audit(db,kind) for kind in SPECS]
    finally:
        db.close()
    print("Contadores e cobertura conferidos." if all(results) else "Pendente. Preservar histórico.")
    return 0 if all(results) else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("Incompleto",type(exc).__name__,exc.args[0] if exc.args and type(exc.args[0]) is int else "-")
        raise SystemExit(1)
