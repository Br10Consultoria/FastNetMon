"""Amostragem de capacidade e histórico consolidado Huawei. Relógio UTC."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import runpy
import shutil
import time

A = runpy.run_path(str(Path(__file__).with_name("pilot-day-coverage.py")))
MIN = timedelta(minutes=1)
STEP = 5*MIN
HOUR = 60*MIN
DAY = 24*HOUR
TABLES = {"f2": "orby_ip_pairs_minute", "f4": "orby_flow_minute"}
DDL = {
    "orby_pilot_history": """kind CHAR(2), span_min SMALLINT, stamp DATETIME,
        origin VARCHAR(20) NOT NULL, records DECIMAL(32,0), packets DECIMAL(32,0),
        octets DECIMAL(32,0), PRIMARY KEY(kind,span_min,stamp)""",
    "orby_pilot_checks": """kind CHAR(2), stamp DATETIME, span_min SMALLINT,
        checked DATETIME NOT NULL, result VARCHAR(40), maria_ms INT, ch_ms INT,
        PRIMARY KEY(kind,span_min,stamp), INDEX ix_checked(checked)""",
    "orby_pilot_space": """stamp DATETIME PRIMARY KEY, used_g DOUBLE, free_g DOUBLE,
        margin_g DOUBLE, host_g DOUBLE, f2_g DOUBLE, f4_g DOUBLE, traffic_g DOUBLE,
        compressed_g DOUBLE, oldest2 DATETIME, newest2 DATETIME, oldest4 DATETIME,
        newest4 DATETIME, rolling_ok TINYINT, retention_ok TINYINT,
        grafana_queries DECIMAL(32,0), grafana_ps DECIMAL(32,0)"""
}


def create(c):
    for table, fields in DDL.items():
        c.execute(f"CREATE TABLE IF NOT EXISTS {table} ({fields}) ENGINE=InnoDB COMMENT='orby-history-v1'")
        c.execute("SELECT TABLE_COMMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
                  "AND TABLE_NAME=%s", (table,))
        if c.fetchone() != ('orby-history-v1',):
            raise ValueError("Tabela preexistente incompatível")
        c.execute("SELECT COUNT(*) FROM information_schema.SCHEMA_PRIVILEGES WHERE TABLE_SCHEMA=DATABASE() "
                  "AND GRANTEE=%s AND PRIVILEGE_TYPE='SELECT'", ("'orbymon_grafana'@'127.0.0.1'",))
        if not c.fetchone()[0]:
            c.execute(f"GRANT SELECT ON orbymon.{table} TO 'orbymon_grafana'@'127.0.0.1'")


def grafana_counters(c):
    # Somente métricas agregadas. Não habilita performance_schema nem lê texto SQL.
    c.execute("SELECT @@performance_schema")
    if c.fetchone()[0]:
        c.execute("""SELECT SUM(COUNT_STAR), SUM(SUM_TIMER_WAIT)
            FROM performance_schema.events_statements_summary_by_account_by_event_name
            WHERE USER='orbymon_grafana' AND EVENT_NAME='statement/sql/select'""")
        return c.fetchone()
    return (None, None)


def space(c, now, healthy):
    root = Path('/')
    data = Path('/var/lib/mysql')
    used, free, margin = (v/2**30 for v in disk(data))
    host = used + (disk(root)[0]/2**30 if root.stat().st_dev != data.stat().st_dev else 0)
    sizes, compressed, bounds = [], 0, []
    for table in [*TABLES.values(), 'orby_traffic_minute']:
        c.execute("SELECT ROW_FORMAT,(DATA_LENGTH+INDEX_LENGTH)/1073741824.0 "
                  "FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s", (table,))
        fmt, size = c.fetchone()
        sizes.append(size)
        if fmt == 'Compressed':
            compressed += size
        if table in TABLES.values():
            for order in ('ASC','DESC'):
                c.execute(f"SELECT bucket_utc FROM {table} FORCE INDEX(PRIMARY) WHERE source='huawei' "
                          f"AND bucket_utc<=UTC_TIMESTAMP() ORDER BY bucket_utc {order} LIMIT 1")
                bounds.append((c.fetchone() or [None])[0])
    c.execute("REPLACE INTO orby_pilot_space VALUES ("+','.join(['%s']*17)+")",
              (now,used,free,margin,host,*sizes,compressed,*bounds,*healthy,*grafana_counters(c)))
    print('Dados GiB %.2f, livre %.2f, margem %.2f, raiz e dados %.2f' % (used,free,margin,host))


def disk(path):
    u = shutil.disk_usage(path)
    return u.used, u.free, A["policy"]["margin"](u)


def maria(c, kind, begin, end):
    metrics = A['SPECS'][kind][-1].split(',')
    sums = ','.join(f'SUM({x})' for x in metrics)
    c.execute(f"SELECT bucket_utc,{sums} FROM {TABLES[kind]} FORCE INDEX(PRIMARY) "
              "WHERE source='huawei' AND bucket_utc>=%s AND bucket_utc<%s GROUP BY bucket_utc LIMIT 6",
              (begin,end))
    return {str(row[0]): tuple(Decimal(str(x)) for x in row[1:]) for row in c.fetchall()}


def certified(db, kind, begin, end, cutoff, times):
    # O fechamento histórico aguarda a margem de quatro horas para arquivos tardios.
    t = begin-STEP
    stop = min(end+4*HOUR+STEP, cutoff)
    wanted = {}
    if stop < end:
        return {}, 'aguardando'
    while t < stop:
        u = min(t+HOUR,stop)
        part, missing, bad = A['expected'](kind,A['batches'](db,kind,t,u),t,u,window=(begin,end))
        if missing or bad or wanted.keys() & part.keys():
            return {}, 'lote V2 incompleto'
        wanted.update(part)
        t = u
    ticks = {str(begin+i*MIN) for i in range((end-begin)//MIN)}
    if {k[0] for k in wanted} != ticks:
        return {}, 'minutos incompletos'
    start = time.monotonic()
    try:
        rows = A['reader'](A['query'](kind,begin,end-begin))
    finally:
        times[1] = int((time.monotonic()-start)*1000)
    if any(A['compare'](wanted,rows)):
        return {}, 'divergência V2'
    totals = defaultdict(lambda:[0,0,0])
    for stamp, token, count, *metrics in rows:
        for j, x in enumerate(metrics):
            totals[stamp][j] += int(Decimal(str(x)))
    return {k:tuple(v) for k,v in totals.items()}, 'V2 OK'


def consolidate(minutes, begin, span):
    rows = [minutes[str(begin+i*MIN)] for i in range(span)]
    return tuple(map(sum, zip(*rows)))


def measure(db, kind, begin, span, now):
    end = begin + span*MIN
    times = [None,None]
    live, remote = {}, {}
    if span == 5:
        start = time.monotonic()
        try:
            with db.cursor() as c:
                live = maria(c,kind,begin,end)
        except Exception as exc:
            print(kind,'MariaDB',type(exc).__name__)
        times[0] = int((time.monotonic()-start)*1000)
    try:
        remote, result = certified(db,kind,begin,end,now-3*MIN,times)
    except Exception as exc:
        result = 'erro '+type(exc).__name__[:30]
    chosen, origin = {}, ''
    if span == 5:
        if len(live)==5:
            chosen,origin = live,'MariaDB'
            if remote:
                result = 'paridade OK' if live==remote else 'divergência MariaDB'
        elif remote:
            chosen,origin,result = remote,'CH V2 provisório','MariaDB incompleto'
        else:
            result = 'sem fonte completa'
    elif remote:
        chosen,origin = remote,'ClickHouse V2'
    print(kind,begin,span,origin,result,'ms Maria/CH',*times,flush=True)
    # Uma hora validada substitui os doze blocos provisórios em transação única.
    with db.cursor() as c:
        db.begin()
        try:
            c.execute("REPLACE INTO orby_pilot_checks VALUES (%s,%s,%s,%s,%s,%s,%s)",
                      (kind,begin,span,now,result,*times))
            if chosen:
                for offset in range(0,span,5):
                    stamp = begin+offset*MIN
                    save(c,kind,stamp,5,origin,consolidate(chosen,stamp,5))
                if span==60:
                    save(c,kind,begin,60,origin,consolidate(chosen,begin,60))
            db.commit()
        except BaseException:
            db.rollback()
            raise


def save(c, kind, stamp, span, origin, totals):
    c.execute("REPLACE INTO orby_pilot_history VALUES (%s,%s,%s,%s,%s,%s,%s)",
              (kind,span,stamp,origin,*totals))


def next_hour(c,kind,now):
    last = (now-4*HOUR-8*MIN).replace(minute=0)-HOUR
    c.execute("SELECT stamp,checked,result FROM orby_pilot_checks WHERE kind=%s AND span_min=60 "
              "AND stamp>=%s",(kind,now-7*DAY))
    seen = {s:(t,v) for s,t,v in c.fetchall()}
    for i in range(168):
        stamp = last-i*HOUR
        if stamp < now-7*DAY+HOUR:
            break
        if stamp not in seen:
            return stamp
        checked,result = seen[stamp]
        if result!='V2 OK' and checked < now-12*HOUR:
            return stamp


def collect(db, healthy):
    now = datetime.now(timezone.utc).replace(second=0,microsecond=0,tzinfo=None)
    now -= (now.minute%5)*MIN
    with db.cursor() as c:
        space(c,now,healthy)
        for table,col,days,extra in [('space','stamp',30,''),('checks','stamp',8,''),
                ('history','stamp',30,' AND span_min=5'),('history','stamp',90,' AND span_min=60')]:
            c.execute(f"DELETE FROM orby_pilot_{table} WHERE {col}<%s{extra} LIMIT 500",(now-days*DAY,))
    for kind in TABLES:
        measure(db,kind,now-2*STEP,5,now)
        with db.cursor() as c:
            stamp = next_hour(c,kind,now)
        if stamp:
            measure(db,kind,stamp,60,now)


def connect(lock=True):
    import pymysql
    db = pymysql.connect(unix_socket='/run/mysqld/mysqld.sock', user='root', database='orbymon',
                         charset='utf8mb4',autocommit=True,connect_timeout=4,read_timeout=12)
    with db.cursor() as c:
        c.execute("SET SESSION time_zone='+00:00', max_statement_time=5, lock_wait_timeout=2, innodb_lock_wait_timeout=2")
        if not lock:
            return db
        c.execute("SELECT GET_LOCK('orby_pilot_history_v1',0)")
        if c.fetchone() != (1,):
            raise RuntimeError('Outra coleta em andamento')
    return db


def timer_ok(unit):
    import subprocess
    def value(ext, key):
        return subprocess.check_output(['systemctl','show',unit+ext,'-p',key,'--value'],
                                       timeout=5,text=True).strip()
    return int(value('.timer','ActiveState')=='active' and value('.service','Result')=='success'
               and value('.service','ExecMainExitTimestamp')!='')


if __name__=='__main__':
    with connect() as db:
        collect(db,[timer_ok(x) for x in ('orbyflow-pilot-rolling','orbymon-retention')])
