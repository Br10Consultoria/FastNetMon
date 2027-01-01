"""Cópia local F2 ou F4 Huawei de 29/12 UTC. Somente leitura no MariaDB. Sem expurgo."""
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
import argparse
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
F4 = "orby_flow_minute"
F4_ORDER = ("source,bucket_utc,direction,scope,local_ip,subscriber_ip,remote_ip,"
            "protocol,local_port,remote_port,input_if,output_if")
F4_COLUMNS = ("source bucket_utc direction scope pool local_ip subscriber_ip remote_ip protocol "
              "local_port remote_port input_if output_if packets bytes syn_packets zero_port_packets flows").split()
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


def metadata(c, f4=False):
    print("Conferindo estrutura", F4 if f4 else TABLE, flush=True)
    if f4:
        c.execute(f"SHOW CREATE TABLE {F4}")
        ddl = c.fetchone()[1]
        require("ENGINE=InnoDB" in ddl, "Motor F4 inesperado")
        return ddl
    c.execute("""SELECT PARTITION_NAME,PARTITION_DESCRIPTION FROM information_schema.PARTITIONS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND PARTITION_METHOD='RANGE COLUMNS'
        AND REPLACE(PARTITION_EXPRESSION,'`','')='bucket_utc'
        ORDER BY PARTITION_ORDINAL_POSITION""", (TABLE,))
    parts = list(c)
    pos = next((i for i, p in enumerate(parts) if p[0] == 'p20261229'), 0)
    require(pos > 0 and all(datetime.fromisoformat(parts[pos-1+i][1].strip("'")) ==
                            DAY + timedelta(days=i) for i in (0, 1)), "Partição inesperada")
    for op in ("<", ">"):
        print("Conferindo fonte F2", op, flush=True)
        c.execute(f"SELECT 1 FROM {PART} WHERE source {op} 'huawei' LIMIT 1")
        require(c.fetchone() is None, "Fonte adicional na partição")
    c.execute(f"SHOW CREATE TABLE {TABLE}")
    ddl = c.fetchone()[1]
    require('ENGINE=InnoDB' in ddl, 'Motor inesperado')
    return ddl


def line(obj):
    return (json.dumps(obj, default=str, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode()


def decode(data, f4=False):
    row = json.loads(data)
    row[1] = datetime.fromisoformat(row[1])
    if f4:
        return tuple(row)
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


def query(f4, after="", limit=1024, target=None):
    target = F4 + " FORCE INDEX (PRIMARY)" if f4 else (target or PART)
    order = F4_ORDER if f4 else ORDER
    return (f"SELECT * FROM {target} WHERE source='huawei' AND bucket_utc >= %s "
            f"AND bucket_utc < %s {after} ORDER BY {order} LIMIT {limit}")


def plan(c, f4, start):
    c.execute("EXPLAIN " + query(f4), (start, start + timedelta(minutes=1)))
    row = dict(zip((d[0].lower() for d in c.description), c.fetchone()))
    print("Plano por minuto", row["type"], row["key"], "estimativa", row["rows"], flush=True)
    require(row["key"] == "PRIMARY" and row["type"] == "range", "Plano sem intervalo primário")


def continuation(fields, values):
    # Comparação lexicográfica explícita para o otimizador de intervalos do MariaDB.
    terms, params = [], []
    for i, field in enumerate(fields):
        tests = [f"{k}=%s" for k in fields[:i]] + [f"{field}>%s"]
        terms.append("(" + " AND ".join(tests) + ")")
        params.extend(values[:i+1])
    return "AND (" + " OR ".join(terms) + ")", tuple(params)


def read_minute(c, minute, f4, size, remaining, target=None):
    bounds = (minute, minute + timedelta(minutes=1))
    fields = (F4_ORDER if f4 else ORDER).split(",")[1:]
    after, params = "", ()
    data = bytearray()
    count = 0
    while True:
        c.execute(query(f4, after, size, target), bounds + params)
        columns = [x[0] for x in c.description]
        if f4:
            require(columns == F4_COLUMNS, "Layout F4 inesperado")
        else:
            require(len(columns) == 24 and columns[:9] == ORDER.split(",") and
                    columns[17:21] == ["src_latitude", "src_longitude", "dst_latitude", "dst_longitude"],
                    "Layout F2 inesperado")
        page = list(c)
        for row in page:
            require(row[0] == "huawei" and row[1] == minute, "Origem ou minuto inesperado")
            encoded = line(row)
            require(decode(encoded, f4) == row, "Falha ao recuperar campos")
            data.extend(encoded)
            count += 1
            require(len(data) <= remaining, "Bloco maior que 64 MiB")
        if len(page) < size:
            break
        key = tuple(page[-1][columns.index(k)] for k in fields)
        after, params = continuation(fields, key)
    require(count > 0, "Cobertura incompleta")
    return columns, data, count


def segment(c, start, ddl, f4=False):
    data = bytearray()
    count = 0
    for offset in range(10):
        minute = start + timedelta(minutes=offset)
        for size in (1024, 256, 64):
            try:
                c.execute("START TRANSACTION READ ONLY")
                try:
                    columns, payload, n = read_minute(c, minute, f4, size, 64*MIB-len(data))
                finally:
                    c.execute("ROLLBACK")
                break
            except Exception as exc:
                if exc.args[:1] != (1969,) or size == 64:
                    print("Falha na leitura UTC", minute, "página", size, flush=True)
                    raise
                print("1969 UTC", minute, "repetindo minuto com página", size//4, flush=True)
                time.sleep(2)
        if not offset:
            data.extend(line(dict(columns=columns, schema=ddl, utc=start)))
        data.extend(payload)
        require(len(data) <= 64*MIB, "Bloco maior que 64 MiB")
        count += n
    return data, count


def archive(db, folder, guard, f4=False):
    with db.cursor() as c:
        c.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        c.execute("SET SESSION TRANSACTION READ ONLY")
        c.execute("SET SESSION max_statement_time=20, lock_wait_timeout=2, time_zone='+00:00'")
        ddl = metadata(c, f4)
        plan(c, f4, DAY)
    manifest = []
    total = raw = rows = 0
    for i in range(144):
        guard()
        start = DAY + i*STEP
        with db.cursor() as c:
            data, count = segment(c, start, ddl, f4)
        name = start.strftime("%H%M.jsonl.gz")
        digest = hashlib.sha256(data).hexdigest()
        packed = gzip.compress(data, compresslevel=3, mtime=0)
        require(total + len(packed) <= LIMIT, "Limite de arquivo atingido")
        total += publish(folder, name, packed, digest)
        raw += len(data)
        rows += count
        manifest.append(dict(file=name, sha256_jsonl=digest, rows=count))
        if i < 3 or i % 6 == 5:
            print(start + STEP, "UTC blocos", i+1, "linhas", rows, f"gzip={total/MIB:.2f} MiB")
        time.sleep(.2)
    with db.cursor() as c:
        require(metadata(c, f4) == ddl, "Estrutura alterada")
    guard()
    payload = line(manifest)
    digest = hashlib.sha256(payload).hexdigest()
    publish(folder, "manifest.json.gz", gzip.compress(payload), digest)
    print("SHA256 manifesto descompactado", digest)
    print(f"144/144 blocos conferidos, {rows} linhas, JSONL {raw/MIB:.2f} MiB, gzip {total/MIB:.2f} MiB")


def main():
    import pymysql
    parser = argparse.ArgumentParser()
    parser.add_argument("--f4", action="store_true", help="Copiar somente Huawei F4")
    f4 = parser.parse_args().f4
    folder = Path("/root/orbyflow-f4-20261229") if f4 else OUT
    os.umask(0o077)
    before = observer()
    margin = runpy.run_path(str(Path(__file__).with_name("pilot-storage-review.py")))["margin"]
    folder.mkdir(mode=0o700, exist_ok=True)
    st = folder.stat()
    require(folder.resolve() == folder and st.st_uid == 0 and st.st_mode & 0o777 == 0o700 and
            st.st_dev != Path("/var/lib/mysql").stat().st_dev, "Destino inseguro ou mesmo volume")
    lock = os.open("/root/.orbyflow-archive.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    fd = os.open(folder, os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def guard():
        require(observer() == before, "Execução SOC mudou")
        for path in (folder, "/var/lib/mysql"):
            require(margin(shutil.disk_usage(path)) > 10*1024**3, "Margem de segurança insuficiente")
        require(sum(p.stat().st_size for p in folder.iterdir()) < LIMIT, "Destino cheio")

    guard()
    with pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", database="orbymon",
                         autocommit=True, connect_timeout=4, read_timeout=25, charset="utf8mb4") as db:
        archive(db, folder, guard, f4)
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
