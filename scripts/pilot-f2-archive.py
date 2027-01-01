"""Cópia local F2 de 29/12 UTC. Somente leitura no MariaDB. Sem expurgo."""
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
import fcntl
import gzip
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import tempfile
import time

DAY = datetime(2026, 12, 29)
STEP = timedelta(minutes=10)
OUT = Path("/root/orbyflow-f2-20261229")
TABLE = "orby_ip_pairs_minute"
PART = TABLE + " PARTITION (p20261229) FORCE INDEX (PRIMARY)"
ORDER = "source,bucket_utc,src_ip,dst_ip,protocol,dst_port,input_if,output_if,netflow_direction"
LIMIT = 6 * 1024**3
MIB = 1024**2


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def observer():
    unit = "orbyflow-soc-observer.service"
    subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
    value = subprocess.check_output(["systemctl", "show", unit, "-p", "InvocationID", "--value"],
                                    text=True).strip()
    require(bool(value), "Observador sem identificação")
    return value


def metadata(c):
    c.execute("""SELECT PARTITION_NAME,PARTITION_DESCRIPTION FROM information_schema.PARTITIONS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND PARTITION_METHOD='RANGE COLUMNS'
        AND REPLACE(PARTITION_EXPRESSION,'`','')='bucket_utc'
        ORDER BY PARTITION_ORDINAL_POSITION""", (TABLE,))
    parts = list(c)
    pos = next((i for i, p in enumerate(parts) if p[0] == 'p20261229'), 0)
    require(pos > 0 and all(datetime.fromisoformat(parts[pos-1+i][1].strip("'")) ==
                            DAY + timedelta(days=i) for i in (0, 1)), "Partição inesperada")
    for direction in ("ASC", "DESC"):
        c.execute(f"SELECT source FROM {PART} ORDER BY source {direction} LIMIT 1")
        require(c.fetchone() == ("huawei",), "Fonte adicional ou partição vazia")
    c.execute(f"SHOW CREATE TABLE {TABLE}")
    ddl = c.fetchone()[1]
    require('ENGINE=InnoDB' in ddl, 'Motor inesperado')
    return ddl


def line(obj):
    return (json.dumps(obj, default=str, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode()


def decode(data):
    row = json.loads(data)
    row[1] = datetime.fromisoformat(row[1])
    for i in range(17, 21):
        if row[i] is not None:
            row[i] = Decimal(row[i])
    return tuple(row)


def check_file(path, digest):
    actual = hashlib.sha256()
    with gzip.open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(MIB), b""):
            actual.update(chunk)
    require(actual.hexdigest() == digest, "Divergência na releitura")


def publish(folder, name, data, digest):
    final = folder / name
    require(not final.is_symlink(), "Link inesperado")
    if final.exists():
        check_file(final, digest)
        return final.stat().st_size
    with tempfile.NamedTemporaryFile(dir=folder) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        check_file(tmp.name, digest)
        os.link(tmp.name, final)
    return len(data)


def segment(c, start, ddl):
    c.execute(f"SELECT * FROM {PART} WHERE source='huawei' AND bucket_utc >= %s "
              f"AND bucket_utc < %s ORDER BY {ORDER}", (start, start + STEP))
    columns = [x[0] for x in c.description]
    require(len(columns) == 24 and columns[:9] == ORDER.split(",") and
            columns[17:21] == ["src_latitude", "src_longitude", "dst_latitude", "dst_longitude"],
            "Layout F2 inesperado")
    data = bytearray(line(dict(columns=columns, schema=ddl, utc=start)))
    minutes = set()
    count = 0
    for row in c:
        encoded = line(row)
        require(decode(encoded) == row, "Falha ao recuperar campos")
        minutes.add(row[1])
        data.extend(encoded)
        count += 1
        require(len(data) <= 64*MIB, "Bloco maior que 64 MiB")
    require(minutes == {start + timedelta(minutes=i) for i in range(10)}, "Cobertura incompleta")
    return data, count


def archive(db, folder, guard):
    from pymysql.cursors import SSCursor
    with db.cursor() as c:
        c.execute("SET SESSION TRANSACTION READ ONLY")
        c.execute("SET SESSION max_statement_time=20, lock_wait_timeout=2, time_zone='+00:00'")
        ddl = metadata(c)
    manifest = []
    total = raw = rows = 0
    for i in range(144):
        guard()
        start = DAY + i*STEP
        with db.cursor(SSCursor) as c:
            data, count = segment(c, start, ddl)
        name = start.strftime("%H%M.jsonl.gz")
        digest = hashlib.sha256(data).hexdigest()
        packed = gzip.compress(data, compresslevel=3, mtime=0)
        require(total + len(packed) <= LIMIT, "Limite de arquivo atingido")
        total += publish(folder, name, packed, digest)
        raw += len(data)
        rows += count
        manifest.append(dict(file=name, sha256_jsonl=digest, rows=count))
        if i == 0 or i % 6 == 5:
            print(start + STEP, "UTC blocos", i+1, "linhas", rows, f"gzip={total/MIB:.2f} MiB")
        time.sleep(.2)
    with db.cursor() as c:
        require(metadata(c) == ddl, "Estrutura alterada")
    guard()
    payload = line(manifest)
    digest = hashlib.sha256(payload).hexdigest()
    publish(folder, "manifest.json.gz", gzip.compress(payload), digest)
    print("SHA256 manifesto descompactado", digest)
    print(f"144/144 blocos conferidos, {rows} linhas, JSONL {raw/MIB:.2f} MiB, gzip {total/MIB:.2f} MiB")


def main():
    import pymysql
    os.umask(0o077)
    before = observer()
    margin = runpy.run_path(str(Path(__file__).with_name("pilot-storage-review.py")))["margin"]
    OUT.mkdir(mode=0o700, exist_ok=True)
    st = OUT.stat()
    require(OUT.resolve() == OUT and st.st_uid == 0 and st.st_mode & 0o777 == 0o700 and
            st.st_dev != Path("/var/lib/mysql").stat().st_dev, "Destino inseguro ou mesmo volume")
    fd = os.open(OUT, os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def guard():
        require(observer() == before, "Execução SOC mudou")
        for path in (OUT, "/var/lib/mysql"):
            require(margin(shutil.disk_usage(path)) > 10*1024**3, "Margem de segurança insuficiente")
        require(sum(p.stat().st_size for p in OUT.iterdir()) < LIMIT, "Destino cheio")

    guard()
    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", database="orbymon",
                         autocommit=True, connect_timeout=4, read_timeout=25, charset="utf8mb4") as db:
        archive(db, OUT, guard)
    os.fsync(fd)
    guard()
    print("Observador preservado. Cópia local conferida. Nenhuma remoção.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Interrompido", type(exc).__name__, str(exc) if type(exc) is RuntimeError
              else next((n for n in exc.args if isinstance(n, int)), ""))
        raise SystemExit(1)
