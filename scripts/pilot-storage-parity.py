#!/usr/bin/env python3
"""Amostras Huawei fechadas, somente leitura, sem exportar identificadores."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from collections import Counter
import argparse
import subprocess
import gzip
from http.client import HTTPConnection
import json
import re
from pathlib import Path

LIMIT = 20000
TABLES = {
    "F2": ("orby_ip_pairs_minute", "orby_ip_pairs_minute", "bucket_utc",
           "src_ip dst_ip protocol dst_port input_if output_if netflow_direction",
           "src_prefix dst_prefix src_asn dst_asn src_asn_name dst_asn_name src_country dst_country "
           "src_latitude src_longitude dst_latitude dst_longitude",
           "total_packets total_bytes flow_records"),
    "F4": ("orby_flow_minute", "flow_minute", "bucket",
           "direction scope local_ip subscriber_ip remote_ip protocol local_port remote_port input_if output_if",
           "pool", "packets bytes syn_packets zero_port_packets flows"),
}


def clickhouse(sql):
    env = Path("/etc/orbymon/clickhouse-reader.env").read_text().splitlines()
    password = next(line.split("=", 1)[1] for line in env if line.startswith("ORBYMON_CH_PASSWORD="))
    con = HTTPConnection("127.0.0.1", 8123, timeout=10)
    try:
        con.request("POST", "/?max_execution_time=6&max_threads=1&max_memory_usage=134217728",
                    body=sql + " FORMAT JSONCompactEachRow",
                    headers={"X-ClickHouse-User": "orbyflow_reader", "X-ClickHouse-Key": password})
        response = con.getresponse()
        if response.status != 200:
            raise RuntimeError("ClickHouse HTTP %d" % response.status)
        data = response.read(16*1024*1024 + 1)
        if len(data) > 16*1024*1024:
            raise OverflowError
        return [json.loads(line, parse_float=Decimal) for line in data.splitlines()]
    finally:
        con.close()


def read(db, kind, minute, *, diagnose=False):
    maria, ch, bucket, keys, attrs, metrics = TABLES[kind]
    cols = ",".join((keys + " " + attrs + " " + metrics).split())
    stamp = minute.strftime("%Y-%m-%d %H:%M:%S")
    with db.cursor() as cur:
        cur.execute("SET SESSION max_statement_time=6")
        cur.execute("START TRANSACTION READ ONLY")
        try:
            sql = f"SELECT {cols} FROM {maria} WHERE source='huawei' AND bucket_utc=%s"
            if diagnose:
                forced = sql.replace(" WHERE ", " FORCE INDEX (PRIMARY) WHERE ")
                plans = []
                for query in (sql, forced):
                    cur.execute("EXPLAIN "+query+f" LIMIT {LIMIT+1}", (stamp,))
                    plan = dict(zip((d[0].lower() for d in cur.description),cur.fetchone()))
                    plans.append(f"{plan['type']}/{plan['key']}/{plan['rows']}")
                print("EXPLAIN tipo/índice/estimativa padrão e dirigido", *plans, flush=True)
                sql = forced
            cur.execute(sql+f" LIMIT {LIMIT+1}", (stamp,))
            rows = cur.fetchall()
        finally:
            db.rollback()
    other = clickhouse(f"SELECT {cols} FROM orbyflow.{ch} WHERE source='huawei' "
                       f"AND {bucket}=toDateTime('{stamp}','UTC') LIMIT {LIMIT+1}")
    return rows, other


def group(kind, rows):
    _, _, _, keys, attrs, metrics = TABLES[kind]
    k, n = len(keys.split()), len(metrics.split())
    groups = {}
    for row in rows:
        if len(row) != k + len(attrs.split()) + n:
            raise ValueError
        key = tuple(map(str, row[:k]))
        meta = tuple(Decimal(str(v)) if v is not None and name.endswith(('latitude', 'longitude'))
                     else None if v is None else str(v)
                     for name, v in zip(attrs.split(), row[k:-n]))
        values, variants = groups.setdefault(key, ([Decimal(0)] * n, set()))
        variants.add(meta)
        for i, value in enumerate(row[-n:]):
            number = Decimal(str(value))
            if not number.is_finite():
                raise ValueError
            values[i] += number
    return groups


def differences(kind, a, b, common):
    fields = TABLES[kind][4].split()
    counts = Counter()
    for key in common:
        if a[key][1] == b[key][1]:
            continue
        for i, name in enumerate(fields):
            left, right = ({v[i] for v in groups[key][1]} for groups in (a, b))
            if left == right:
                continue
            reason = "valor"
            if len(right) > 1:
                reason = "variantes_CH"
            elif None in left or None in right:
                reason = "nulo"
            elif name.endswith(("latitude", "longitude")) and left == {
                    v.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP) for v in right}:
                reason = "arredondamento_6"
            counts[name + "/" + reason] += 1
    return " ".join(f"{field}={n}" for field, n in sorted(counts.items()))


def compare(kind, maria, ch):
    if max(len(maria), len(ch)) > LIMIT:
        return "INCOMPLETO limite de linhas", False
    if not maria and not ch:
        return "SEM AMOSTRA", False
    a, b = group(kind, maria), group(kind, ch)
    common = a.keys() & b.keys()
    counters = sum(a[k][0] != b[k][0] for k in common)
    attrs = sum(a[k][1] != b[k][1] for k in common)
    same = sum(a[k] == b[k] for k in common)
    repeats = len(ch) - len({tuple(row) for row in ch})
    report = (f"linhas Maria/CH={len(maria)}/{len(ch)} extras por chave CH={len(ch)-len(b)} "
              f"linhas idênticas extras CH={repeats} equivalentes={same} só Maria={len(a)-len(common)} "
              f"só CH={len(b)-len(common)} contadores divergentes={counters} atributos divergentes={attrs}")
    keys_ok = len(common) == len(a) == len(b) and len(maria) == len(a)
    report += " chaves+contadores=" + ("OK" if keys_ok and not counters else "REVISAR")
    if attrs:
        detail = differences(kind, a, b, common)
        report += " campos: " + detail
        if detail and all("/arredondamento_6=" in token for token in detail.split()):
            report += " diferenças de atributos restritas ao arredondamento"
    if repeats:
        distinct = group(kind, set(map(tuple, ch)))
        changed = sum(a[k][0] == b[k][0] and a[k][0] != distinct[k][0] for k in common)
        report += f" chaves que perderiam paridade com DISTINCT={changed}"
    if maria:
        raw = b"".join(json.dumps(row, default=str, ensure_ascii=False, separators=(",", ":")).encode()
                       + b"\n" for row in maria)
        packed = gzip.compress(raw, compresslevel=3)
        if gzip.decompress(packed) != raw:
            raise ValueError
        report += f" JSON/Gzip={len(raw)}/{len(packed)} bytes restauração OK"
    return report, not repeats and same == len(a) == len(b) and len(a) == len(maria)


def a10_usage(folder):
    days = {}
    for path in folder.iterdir():
        match = re.fullmatch(r"nat-events-([0-9]{8})([0-9]{2})[.]tsv([.]gz)?", path.name)
        if not match or path.is_symlink():
            continue
        day, hour, gz = match.groups()
        stat = path.stat()
        hours, sizes = days.setdefault(day, (set(), [0, 0]))
        hours.add(hour)
        sizes[int(bool(gz))] += stat.st_blocks * 512
    for day in sorted(days)[-16:]:
        hours, (plain, packed) = days[day]
        print(f"A10 UTC {day} horas={len(hours)} TSV={plain/2**20:.1f} MiB gzip={packed/2**20:.1f} MiB")
    if not days:
        print("A10 sem arquivos horários reconhecidos")


def zstd(data, mode):
    return subprocess.run(["/usr/bin/zstd", "-q", "-c", "-T1", mode], input=data,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=15, check=True, env={"LC_ALL": "C"}).stdout


def benchmark(folder, now):
    # Somente o início de arquivos antigos, sem escrever cópias, nomes ou conteúdo.
    for age in (4, 12, 24):
        hour = (now - timedelta(hours=age)).strftime("%Y%m%d%H")
        path = folder / f"nat-events-{hour}.tsv.gz"
        if path.is_symlink() or not path.is_file():
            print("A10 UTC", hour, "sem amostra")
            continue
        with gzip.open(path, "rb") as stream:
            raw = stream.read(8 * 1024 * 1024)
        if not raw:
            print("A10 UTC", hour, "vazio")
            continue
        lengths = {}
        for level in (1, 6):
            compressed = gzip.compress(raw, compresslevel=level)
            if gzip.decompress(compressed) != raw:
                raise ValueError
            lengths["gzip" + str(level)] = len(compressed)
        if Path("/usr/bin/zstd").is_file():
            for mode in ("-3", "-9"):
                compressed = zstd(raw, mode)
                if zstd(compressed, "-d") != raw:
                    raise ValueError
                lengths["zstd" + mode] = len(compressed)
        print("A10 UTC", hour, "bytes", len(raw), lengths, "restauração OK", flush=True)


def main():
    import pymysql
    parser = argparse.ArgumentParser()
    parser.add_argument("--utc", action="append", type=lambda s: datetime.strptime(
        s, "%Y-%m-%dT%H:%M").replace(tzinfo=timezone.utc))
    parser.add_argument("--a10-test", action="store_true")
    args = parser.parse_args()
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    minutes = args.utc or [now - timedelta(minutes=n) for n in (30, 360, 1440)]
    if len(minutes) > 3 or any(t > now - timedelta(minutes=15) for t in minutes):
        parser.error("Use até três minutos UTC encerrados há pelo menos 15 minutos")
    if args.a10_test:
        try:
            benchmark(Path("/var/log/orbymon/a10nat"), now)
        except (OSError, EOFError, subprocess.SubprocessError) as exc:
            print("Ensaio A10 incompleto", type(exc).__name__)

    try:
        a10_usage(Path("/var/log/orbymon/a10nat"))
    except OSError:
        print("A10 indisponível ou rotacionando arquivos")
    db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", database="orbymon",
                         connect_timeout=4, read_timeout=9, charset="utf8mb4")
    ok = True
    try:
        for minute in minutes:
            for kind in TABLES:
                result, match = compare(kind, *read(db, kind, minute))
                print(minute.strftime("%F %R UTC"), kind, result, flush=True)
                ok &= match
    finally:
        db.close()
    print("Paridade agregada nas amostras." if ok else "Amostra pendente de revisão.")
    return 0 if ok else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        print("Teste interrompido", type(exc).__name__, "código", code)
        raise SystemExit(1)
