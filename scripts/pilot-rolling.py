"""Retenção diária UTC no piloto OrbyFlow. O corte inicial descarta F4 e tráfego."""
import argparse
from datetime import date, datetime, timedelta, timezone
import fcntl
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

F2 = 'orby_ip_pairs_minute'
F4 = 'orby_flow_minute'
TRAFFIC = 'orby_traffic_minute'
TARGETS = (F4, TRAFFIC)
KEYS = {
    F2: 'source,bucket_utc,src_ip,dst_ip,protocol,dst_port,input_if,output_if,netflow_direction',
    F4: 'source,bucket_utc,direction,scope,local_ip,subscriber_ip,remote_ip,protocol,local_port,remote_port,input_if,output_if',
    TRAFFIC: 'bucket_utc,src_asn,src_country,dst_asn,dst_country,protocol,dst_port',
}
DAY = timedelta(days=1)
GIB = 1024**3
ENV = Path('/etc/orbymon/retention.env')
UNIT = 'orbyflow-pilot-rolling'
CODE = Path('/usr/local/sbin/orbyflow-pilot-rolling.py')


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def one(c, sql, args=()):
    c.execute(sql, args)
    return c.fetchone()[0]


def schema(c, table):
    c.execute("""SELECT ENGINE, ROW_FORMAT, TABLE_TYPE FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s""", (table,))
    row = c.fetchone()
    require(row and row[0]=='InnoDB' and row[2]=='BASE TABLE', 'Tabela inesperada '+table)
    require(one(c, """SELECT GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX)
        FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE()
        AND TABLE_NAME=%s AND INDEX_NAME='PRIMARY'""", (table,)) == KEYS[table],
        'Chave inesperada '+table)
    require(one(c, """SELECT COUNT(*) FROM information_schema.COLUMNS WHERE
        TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME='bucket_utc'
        AND DATA_TYPE='datetime' AND IS_NULLABLE='NO'""", (table,)) == 1, 'Data inesperada')
    return row[1]


def parts(c, table):
    c.execute("""SELECT PARTITION_NAME,PARTITION_DESCRIPTION,PARTITION_METHOD,
                 REPLACE(PARTITION_EXPRESSION,'`',''),SUBPARTITION_NAME
                 FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA=DATABASE()
                 AND TABLE_NAME=%s ORDER BY PARTITION_ORDINAL_POSITION""", (table,))
    rows = c.fetchall()
    if len(rows)==1 and rows[0][0] is None:
        return []
    require(len(rows)>1 and rows[-1][:2]==('p_future','MAXVALUE'), 'Limite futuro ausente '+table)
    days = []
    for name, upper, method, expr, sub in rows:
        require(method=='RANGE COLUMNS' and expr=='bucket_utc' and sub is None, 'Particionamento inesperado')
        if name=='p_future':
            continue
        require(re.fullmatch('p[0-9]{8}', name), 'Nome inesperado '+name)
        day = datetime.strptime(name, 'p%Y%m%d').date()
        require(datetime.fromisoformat(upper.strip("'"))==datetime.combine(day+DAY, datetime.min.time())
                and (not days or day==days[-1]+DAY), 'Limite ou sequência inválida '+name)
        days.append(day)
    return days


def definitions(first, today):
    entries = []
    while first <= today+7*DAY:
        entries.append(f"PARTITION p{first:%Y%m%d} VALUES LESS THAN ('{first+DAY}')")
        first += DAY
    return ','.join(entries+['PARTITION p_future VALUES LESS THAN (MAXVALUE)'])


def maintain(c, table, today, apply):
    days = parts(c, table)
    require(days and today-31*DAY <= days[-1] and days[0]<=today, 'Calendário fora do piloto '+table)
    old = [d.strftime('p%Y%m%d') for d in days if d < today-DAY]
    print(table, 'expiram', old, 'última data', days[-1])
    if not apply:
        return
    if days[-1] < today+3*DAY:
        c.execute(f'ALTER TABLE {table} REORGANIZE PARTITION p_future INTO ('+
                  definitions(days[-1]+DAY, today)+')')
    if old:
        require(parts(c, table)[:len(days)]==days, 'Calendário alterado')
        c.execute(f'ALTER TABLE {table} DROP PARTITION '+','.join(old))
    final = parts(c, table)
    require(final[0]>=today-DAY and today in final and today+DAY in final, 'Revisar calendário '+table)


def preflight(c, today):
    c.execute("SET SESSION time_zone='+00:00', lock_wait_timeout=3, innodb_lock_wait_timeout=3, innodb_strict_mode=ON")
    require(one(c,'SELECT UTC_DATE()')==today and one(c,'SELECT @@innodb_file_per_table')==1, 'Verifique data e InnoDB')
    require(one(c,"SELECT GET_LOCK('orbyflow_rolling_v1',0)")==1, 'Outra execução')
    require(one(c,"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='orby_hold_f2_20261229'")==0,
            'Reserva F2 presente. Concluir liberação anterior.')
    for table in KEYS:
        fmt = schema(c, table)
        print(table, fmt)
        if table in (F2, F4):
            for op in ('<', '>'):
                c.execute(f"SET STATEMENT max_statement_time=6 FOR SELECT 1 FROM {table} "
                          f"FORCE INDEX (PRIMARY) WHERE source {op} 'huawei' LIMIT 1")
                require(c.fetchone() is None, 'Origem adicional em '+table)
        if table==F2 or parts(c, table):
            maintain(c, table, today, False)
        else:
            print('REINÍCIO DO HISTÓRICO', table)
        if table in TARGETS:
            require(not one(c, """SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
                 AND TABLE_NAME IN (%s,%s)""", (table+'_roll_new',table+'_roll_old')), 'Tabela auxiliar presente. Revisar '+table)
            require(not one(c, """SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA=DATABASE()
                AND EVENT_OBJECT_TABLE=%s""", (table,)), 'Trigger em '+table)
            require(not one(c, """SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE WHERE
                (TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND REFERENCED_TABLE_NAME IS NOT NULL)
                OR (REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME=%s)""", (table,table)), 'Chave estrangeira em '+table)


def cutover(c, today):
    fresh = [t for t in TARGETS if not parts(c,t)]
    if not fresh:
        return
    # Preparar somente tabelas vazias. Uma única troca bloqueia os nomes por pouco tempo.
    made = []
    try:
        for t in fresh:
            new = t+'_roll_new'
            c.execute(f'CREATE TABLE {new} LIKE {t}')
            made.append(new)
            c.execute(f'ALTER TABLE {new} ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=8 PARTITION BY RANGE COLUMNS(bucket_utc) ('+
                      definitions(today-DAY,today)+')')
            require(parts(c,new)[0]==today-DAY, 'Nova tabela inválida')
            for keyword in ('COLUMNS','INDEX'):
                c.execute(f'SHOW {keyword} FROM {t}')
                before = c.fetchall()
                c.execute(f'SHOW {keyword} FROM {new}')
                after = c.fetchall()
                if keyword=='INDEX':
                    before,after = [[r[1:6]+r[7:11] for r in rows] for rows in (before,after)]
                require(before==after, 'Estrutura incompatível '+t)
            require(one(c, """SELECT ROW_FORMAT FROM information_schema.TABLES
                        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s""",(new,))=='Compressed', 'Compressão indisponível')
        print('Trocando',fresh)
        c.execute('RENAME TABLE '+','.join(f'{t} TO {t}_roll_old, {t}_roll_new TO {t}' for t in fresh))
    except Exception:
        for name in made:
            if one(c,"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=%s",(name,)):
                c.execute(f'SELECT 1 FROM {name} LIMIT 1')
                if c.fetchone() is None:
                    c.execute(f'DROP TABLE {name}')
        raise
    for t in fresh:
        require(schema(c,t)=='Compressed' and parts(c,t)[0]==today-DAY,'Troca incompleta '+t)
    for t in fresh:
        c.execute(f'DROP TABLE {t}_roll_old')
        print('Histórico anterior removido', t)


def run_db(c, mode, today):
    preflight(c,today)
    if mode=='check':
        return
    if mode=='apply-reset':
        cutover(c,today)
    for t in TARGETS:
        require(parts(c,t), 'Falta instalação em '+t)
    for t in KEYS:
        maintain(c,t,today,True)


def atomic(path, data, mode, owner=None):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        if owner:
            os.fchown(f.fileno(),*owner)
        os.fchmod(f.fileno(),mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)


def read_config(path):
    target = path
    if path.is_symlink():
        target = path.parent/'managed'/path.name
        require(path.readlink() in (target, Path('managed')/path.name)
                and not target.parent.is_symlink() and target.exists(),
                'Link de retenção fora do layout do Admin ou sem destino')
    elif not path.exists():
        return target, None, ''
    with open(target, 'r', encoding='utf-8',
              opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= 65536,
                'Arquivo de retenção inesperado')
        return target, st, stream.read()


def update_config(path, snapshot, updated):
    target, st, original = snapshot
    require(read_config(path)==snapshot, 'Configuração A10 mudou')
    if original != updated:
        if st is None:
            atomic(target, updated.encode(), 0o644)
        else:
            atomic(target, updated.encode(), st.st_mode & 0o777, (st.st_uid, st.st_gid))
        require(read_config(path)[2]==updated, 'Falha na releitura da configuração')


def retention(text):
    pattern = r"""(?m)^ORBYMON_LOG_RETENTION_DAYS=['"]?([0-9]+)['"]?[ \t]*$"""
    matches = re.findall(pattern,text)
    require(len(matches)==text.count('ORBYMON_LOG_RETENTION_DAYS=')<=1, 'Configuração A10 ambígua')
    if not matches:
        return text.rstrip()+'\nORBYMON_LOG_RETENTION_DAYS=2\n'
    if int(matches[0]) in (1,2):
        return text
    return re.sub(pattern,'ORBYMON_LOG_RETENTION_DAYS=2',text)


def install():
    service = """[Unit]
Description=OrbyFlow piloto - rotacao SQL UTC
After=mariadb.service
[Service]
Type=oneshot
ExecStart=/opt/orbymon/.venv/bin/python -IBu /usr/local/sbin/orbyflow-pilot-rolling.py rotate
Nice=15
TimeoutStartSec=300
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
"""
    timer = """[Unit]
Description=OrbyFlow piloto - retencao horaria
[Timer]
OnCalendar=*-*-* *:16:00 UTC
Persistent=true
[Install]
WantedBy=timers.target
"""
    atomic(CODE,Path(__file__).read_bytes(),0o700)
    for ext, content in (('.service',service),('.timer',timer)):
        atomic(Path('/etc/systemd/system')/(UNIT+ext),content.encode(),0o644)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    subprocess.run(['systemctl','enable','--now',UNIT+'.timer'], check=True)


def main():
    import pymysql
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=['check','apply-reset','rotate'])
    mode=parser.parse_args().mode
    require(os.geteuid()==0,'Use root')
    os.umask(0o077)
    if mode!='rotate':
        lock=os.open('/root/.orbyflow-archive.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        snapshot=read_config(ENV)
        original=snapshot[2]
        print('Configuração de retenção', snapshot[0])
        updated=retention(original)
        print('Logs A10 até dois dias na próxima retenção. Alteração necessária:', original!=updated)
    before=shutil.disk_usage('/var/lib/mysql').free
    with pymysql.connect(unix_socket='/run/mysqld/mysqld.sock', user='root', database='orbymon',
                         charset='utf8mb4',autocommit=True,connect_timeout=5,read_timeout=90) as db:
        run_db(db.cursor(),mode,datetime.now(timezone.utc).date())
    if mode=='apply-reset':
        install()
        update_config(ENV, snapshot, updated)
    after=shutil.disk_usage('/var/lib/mysql').free
    print(mode,'OK. Espaço livre GiB',round(after/GIB,3),'variação',round((after-before)/GIB,3))


if __name__=='__main__':
    main()
