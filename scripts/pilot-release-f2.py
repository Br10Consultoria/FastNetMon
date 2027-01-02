"""Liberação exclusiva da F2 de 29/12/2026 UTC. Sem alteração de retenção."""
import argparse
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
from datetime import datetime, timedelta, timezone
import shutil

HERE = Path(__file__).resolve().parent
A = runpy.run_path(str(HERE / 'pilot-f2-archive.py'))
C = runpy.run_path(str(HERE / 'pilot-day-coverage.py'))
require = A['require']
TABLE = A['TABLE']
STAGE = 'orby_hold_f2_20261229'
FOLDER = A['OUT']
PIN = 'a65561b2cad6c2647206c9d23e7b0996ee73273825cd4cf6497a94bb99aa3ad3'
ROWS = 14685659
GIB = 1024**3


def manifest(folder):
    path = folder / 'manifest.json.gz'
    require(path.is_file() and not path.is_symlink(), 'Manifesto ausente')
    with gzip.open(path) as f:
        data = f.read(1024**2)
    require(hashlib.sha256(data).hexdigest() == PIN, 'Manifesto divergente')
    items = json.loads(data)
    names = [(A['DAY'] + i*A['STEP']).strftime('%H%M.jsonl.gz') for i in range(144)]
    require([x['file'] for x in items] == names and sum(x['rows'] for x in items) == ROWS,
            'Manifesto incompleto')
    for x in items:
        block = folder / x['file']
        require(block.is_file() and not block.is_symlink(), 'Bloco ausente')
        A['check_file'](block, x['sha256_jsonl'])
    print('Arquivo validado, 144 blocos e', ROWS, 'linhas no manifesto')
    return items


def compare(c, items, guard, detached):
    # Na segunda passagem a tabela isolada já está sob LOCK TABLES WRITE.
    # START TRANSACTION nesse ponto soltaria o lock.
    target = STAGE + ' FORCE INDEX (PRIMARY)' if detached else A['PART']
    if detached:
        for condition in ("source < 'huawei'", "source > 'huawei'",
                          "source='huawei' AND bucket_utc < '2026-12-29'",
                          "source='huawei' AND bucket_utc >= '2026-12-30'"):
            c.execute(f'SELECT 1 FROM {target} WHERE {condition} LIMIT 1')
            require(c.fetchone() is None, 'Dados adicionais na tabela isolada')
    for i, x in enumerate(items):
        guard()
        start = A['DAY'] + i*A['STEP']
        with gzip.open(FOLDER / x['file']) as f:
            header = f.readline(1024**2)
        meta = json.loads(header)
        require(meta['utc'] == str(start), 'Horário divergente')
        digest = hashlib.sha256(header)
        total = 0
        for offset in range(10):
            minute = start + A['timedelta'](minutes=offset)
            for size in (1024, 256, 64):
                try:
                    if not detached:
                        c.execute('START TRANSACTION READ ONLY')
                    try:
                        columns, data, n = A['read_minute'](c, minute, False, size, 64*A['MIB'], target)
                    finally:
                        if not detached:
                            c.execute('ROLLBACK')
                    break
                except Exception as e:
                    if e.args[:1] != (1969,) or size == 64:
                        print('Erro em', minute)
                        raise
            require(columns == meta['columns'], 'Colunas divergentes')
            digest.update(data)
            total += n
        require(total == x['rows'] and digest.hexdigest() == x['sha256_jsonl'],
                'Dados divergentes em ' + str(start))
        if i % 6 == 5 or i == 0:
            print('Isolada' if detached else 'Original', i+1, '/144 blocos iguais')


def verify_structure(before, after, today=None):
    if before == after:
        return
    today = today or datetime.now(timezone.utc).date()
    names = re.compile(r"PARTITION `?(p(?:_old|_future|[0-9]{8}))`? VALUES LESS THAN ")
    saved, live = set(names.findall(before)), set(names.findall(after))
    print('Partições ausentes em relação à referência', sorted(saved-live),
          'adicionadas', sorted(live-saved))
    # O primeiro elemento da lista começa por "(" e os demais por espaço.
    # Reconstitui somente a retirada de um prefixo expirado pela política de 7 dias.
    head, sep, tail = before.partition("\n(PARTITION ")
    current, sep2, rest = after.partition("\n(PARTITION ")
    if sep and sep2:
        require(head == current, 'Mudança nas colunas, índices, opções ou particionamento')
        first = re.compile(r"`?p(\d{8})`? VALUES LESS THAN \('(\d{4}-\d{2}-\d{2})(?: 00:00:00)?'\) ENGINE = InnoDB,\n PARTITION ")
        removed = []
        while True:
            old_day, live_day = first.match(tail), first.match(rest)
            if not old_day or not live_day or old_day[1] == live_day[1]:
                break
            start = datetime.strptime(old_day[1], '%Y%m%d')
            end = start + timedelta(days=1)
            require(start < A['DAY'] - timedelta(days=1) and old_day[1] < live_day[1]
                    and end == datetime.fromisoformat(old_day[2])
                    and end.date() <= today - timedelta(days=7),
                    'Partição inicial removida fora da retenção')
            removed.append(old_day[1])
            tail = tail[old_day.end():]
        if removed:
            before = head + sep + tail
            require(all(re.search(r"PARTITION `?p" + day + r"`? VALUES LESS THAN ", tail)
                        for day in ('20261228', '20261229')), 'Limites do dia alvo ausentes')
            print('Partições já expiradas na retenção UTC', ','.join(removed))
            if before == after:
                return
    # Só aceita a expansão diária de p_future feita pela retenção. Todos
    # os caracteres antes da cauda e a definição de p_future são fixos.
    old, new = before.splitlines(keepends=True), after.splitlines(keepends=True)
    message = 'Mudança de partições fora da retenção reconhecida'
    require(len(new) > len(old) >= 3 and old[:-1] == new[:len(old)-1]
            and old[-1] == new[-1] and re.fullmatch(
                r' PARTITION `?p_future`? VALUES LESS THAN \(MAXVALUE\) ENGINE = InnoDB\)', old[-1]), message)
    day = re.compile(r" PARTITION `?p(\d{8})`? VALUES LESS THAN \('(\d{4}-\d{2}-\d{2})(?: 00:00:00)?'\) ENGINE = InnoDB,")
    expected = None
    for line in new[len(old)-2:-1]:
        match = day.fullmatch(line.rstrip('\n'))
        require(match, message)
        start = datetime.strptime(match[1], '%Y%m%d')
        upper = datetime.fromisoformat(match[2])
        require(start >= A['DAY'] and (expected is None or start == expected)
                and upper == start + timedelta(days=1), message)
        expected = upper
    print('Expansão de p_future conferida. Novas partições diárias', len(new)-len(old))


def archived_ddl():
    with gzip.open(FOLDER / '0000.jsonl.gz') as f:
        return json.loads(f.readline(1024**2))['schema']


def release(db, guard, apply, *, single_pass=False):
    items = manifest(FOLDER)
    with db.cursor() as c:
        c.execute("SET SESSION time_zone='+00:00',lock_wait_timeout=3, max_statement_time=20")
        c.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        c.execute("SELECT @@innodb_file_per_table, UTC_DATE() >= '2027-01-01'")
        require(c.fetchone() == (1, 1), 'Verifique espaço por tabela e data')
        c.execute("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=%s", (STAGE,))
        require(c.fetchone() is None, 'Tabela de reserva já existe. Preservada.')
        ddl = A['metadata'](c)
        verify_structure(archived_ddl(), ddl)
        A['plan'](c, False, A['DAY'])
        if apply and single_pass:
            # Recusa partição já esvaziada ou com lacunas óbvias antes da troca.
            for i in range(144):
                start = A['DAY'] + i*A['STEP']
                c.execute(f"SELECT 1 FROM {A['PART']} WHERE source='huawei' "
                          "AND bucket_utc >= %s AND bucket_utc < %s LIMIT 1",
                          (start, start + A['STEP']))
                require(c.fetchone() == (1,), 'Bloco ausente. Nenhuma troca.')
            print('144 blocos presentes. Comparação integral somente na reserva.')
        else:
            compare(c, items, guard, False)
        require(C['audit'](db, 'f2'), 'Cobertura ClickHouse incompleta')
        c.execute('SET SESSION max_statement_time=20')
        latest = A['metadata'](c)
        verify_structure(ddl, latest)
        if not apply:
            print('Prévia concluída, sem alterações')
            return
        guard()
        before = shutil.disk_usage('/var/lib/mysql').free
        print('Preparando reserva', STAGE)
        c.execute(f'CREATE TABLE {STAGE} LIKE {TABLE}')
        c.execute(f'ALTER TABLE {STAGE} REMOVE PARTITIONING')
        c.execute(f'SELECT 1 FROM {STAGE} LIMIT 1')
        require(c.fetchone() is None, 'Reserva ocupada')
        require(A['metadata'](c) == latest, 'Estrutura mudou durante preparo da reserva')
        guard()
        c.execute(f'ALTER TABLE {TABLE} EXCHANGE PARTITION p20261229 WITH TABLE {STAGE}')
        print('29/12 isolado em', STAGE, 'Partição ativa vazia após a troca.')
        c.execute(f'LOCK TABLES {STAGE} WRITE')
        try:
            compare(c, items, guard, True)
            require(manifest(FOLDER) == items, 'Arquivo alterado')
            guard()
            print('Conferência final concluída. Removendo somente', STAGE)
            c.execute(f'DROP TABLE {STAGE}')
            print('Remoção concluída')
        finally:
            c.execute('UNLOCK TABLES')
        after = shutil.disk_usage('/var/lib/mysql').free
        print(f'Variação líquida de espaço livre desde a troca {(after-before)/GIB:+.3f} GiB')
        guard()


def main():
    import pymysql
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['check', 'release-20261229', 'single-pass-20261229'])
    args = parser.parse_args()
    os.umask(0o077)
    require(FOLDER.resolve() == FOLDER and FOLDER.stat().st_uid == 0 and
            FOLDER.stat().st_mode & 0o777 == 0o700 and
            FOLDER.stat().st_dev != Path('/var/lib/mysql').stat().st_dev, 'Verificar destino')
    lock = os.open('/root/.orbyflow-archive.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    invocation = A['observer']()

    def guard():
        require(A['observer']() == invocation, 'Execução SOC mudou')

    guard()
    with pymysql.connect(unix_socket='/run/mysqld/mysqld.sock', user='root', database='orbymon',
                         charset='utf8mb4', autocommit=True, read_timeout=60, connect_timeout=5) as db:
        release(db, guard, args.action != 'check', single_pass=args.action == 'single-pass-20261229')
    print('Observador preservado')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('Interrompido', type(error).__name__, str(error) if type(error) is RuntimeError
              else next((x for x in error.args if isinstance(x, int)), '-'))
        print('Confira a última etapa e preserve eventual tabela', STAGE)
        raise SystemExit(1)
