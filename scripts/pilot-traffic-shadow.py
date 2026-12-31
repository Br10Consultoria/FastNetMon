"""Compara orby_traffic_minute global com projeção Huawei F2, sem gravar."""
from collections import Counter
from datetime import datetime, timezone, timedelta
from decimal import Decimal
from pathlib import Path
import argparse
import runpy
import sys

BASE = Path(__file__).resolve().parent
reader = runpy.run_path(str(BASE / "pilot-storage-parity.py"))
LIMIT = reader["LIMIT"]
COLS = ("src_asn,src_country,dst_asn,dst_country,protocol,dst_port,"
        "src_asn_name,total_packets,total_bytes,flow_records")


def project(rows, detail, dimensions=(0, 1, 2, 3)):
    totals, names = Counter(), {}
    for row in rows:
        if len(row) != 10:
            raise ValueError
        key = (str(row[4]), int(row[5]))
        if detail:
            key += tuple(int(row[i]) if i in (0, 2) else row[i] for i in dimensions)
        names.setdefault(key, set()).add(row[6])
        for i, value in enumerate(row[7:]):
            number = Decimal(str(value))
            if not number.is_finite():
                raise ValueError
            totals[key, i] += number
    return totals, names


def breakdown(maria, ch):
    parts = []
    for label, rows in (("Maria", maria), ("CH", ch)):
        # Ponderar pelos registros evita comparar a quantidade de linhas após agregações diferentes.
        counts = [Decimal(0)] * 6
        for row in rows:
            weight = Decimal(str(row[9]))
            for i, match in enumerate((True, not int(row[0]), not int(row[2]),
                                       not str(row[1] or "").strip(), not str(row[3] or "").strip(),
                                       not str(row[6] or "").strip())):
                if match:
                    counts[i] += weight
        parts.append(label+" registros total/ASN zero origem,destino/país vazio origem,destino/nome vazio="+
                     "/".join(map(str, counts)))
    for label, dims in (("ASN origem", (0,)), ("ASN destino", (2,)), ("país origem", (1,)),
                        ("país destino", (3,)), ("ambos ASN", (0,2)), ("ambos países", (1,3))):
        left, a = project(maria, True, dims)
        right, b = project(ch, True, dims)
        common = a.keys() & b.keys()
        mismatch = sum(any(left[k,i] != right[k,i] for i in range(3)) for k in common)
        parts.append(f"{label} comuns={len(common)} só Maria={len(a)-len(common)} "
                     f"só CH={len(b)-len(common)} comuns com divergência={mismatch}")
    return parts


def compare(maria, ch, diagnose=False):
    if not maria or not ch or max(len(maria), len(ch)) > LIMIT:
        return "INCOMPLETO linhas Maria/CH=%d/%d" % (len(maria), len(ch)), False
    parts = []
    for detail in (False, True):
        left, a = project(maria, detail)
        right, b = project(ch, detail)
        common = a.keys() & b.keys()
        diff = [sum(left[k,i] != right[k,i] for k in common) for i in range(3)]
        parts.append(("ASN/país/protocolo/porta" if detail else "protocolo/porta") +
                     f" grupos Maria/CH={len(a)}/{len(b)} exclusivos={len(a)-len(common)}/{len(b)-len(common)}"
                     f" comuns={len(common)} divergências pacotes/bytes/registros={diff}")
    conflicts = sum(a[k] != b[k] for k in common)
    parts.append(f"nomes ASN divergentes={conflicts} grupos com múltiplos nomes CH={sum(len(v)>1 for v in b.values())}")
    if diagnose:
        parts.extend(breakdown(maria, ch))
    return ("\n  " if diagnose else " | ").join(parts), len(maria) == len(a) and a == b and left == right


def sample(db, stamp, diagnose=False):
    with db.cursor() as c:
        c.execute("SET SESSION max_statement_time=5, lock_wait_timeout=2")
        c.execute("START TRANSACTION READ ONLY")
        try:
            c.execute(f"SELECT {COLS} FROM orby_traffic_minute FORCE INDEX (PRIMARY) "
                      f"WHERE bucket_utc=%s LIMIT {LIMIT+1}", (stamp,))
            maria = c.fetchall()
        finally:
            db.rollback()
    ch = reader["clickhouse"](f"SELECT {COLS} FROM orbyflow.orby_ip_pairs_minute "
                              f"WHERE source='huawei' AND bucket_utc=toDateTime('{stamp}','UTC') LIMIT {LIMIT+1}")
    return compare(maria, ch, diagnose)


def main():
    import pymysql
    parser = argparse.ArgumentParser()
    parser.add_argument("--review-53e9c54", action="store_true", dest="review",
                        help="Repetir as três amostras UTC do piloto e separar ASN e país")
    args = parser.parse_args()
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    if args.review:
        now = datetime(2026, 12, 31, 21, 16, tzinfo=timezone.utc)
    db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock", user="root", database="orbymon",
                         connect_timeout=4, read_timeout=8, charset="utf8mb4")
    ok = True
    try:
        print("Maria global sem coluna de origem x ClickHouse apenas Huawei. Nenhuma escrita.")
        for age in (30, 360, 1440):
            stamp = (now-timedelta(minutes=age)).strftime("%Y-%m-%d %H:%M:%S")
            report, match = sample(db, stamp, args.review)
            print(stamp, "UTC", report, flush=True)
            ok &= match
    finally:
        db.close()
    print("Equivalência nas amostras." if ok else "Revisar reconstrução. Preservar escrita.")
    return 0 if ok else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("Teste incompleto", type(exc).__name__, exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-")
        sys.exit(1)
