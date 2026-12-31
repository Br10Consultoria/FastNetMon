"""Somente leitura. Testa projeção por chave e mede espaço do piloto de 31/12."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
import argparse
import runpy
import time

HERE = Path(__file__).resolve().parent
parity = runpy.run_path(str(HERE/"pilot-storage-parity.py"))
pack = runpy.run_path(str(HERE/"pilot-pack-report.py"))
BASE = datetime(2026,12,31,22,25,35,tzinfo=timezone.utc)
MIB = 1024**2
REF = dict(orby_ip_pairs_minute=55081.488, orby_flow_minute=39168.199,
           orby_traffic_minute=14308.074, orby_flow_ip_minute=5240.031,
           orby_flow_remote_5m=2008.012, orby_traffic_pack_v1=6.004)


def growth(now, root):
    elapsed = (now-BASE).total_seconds()
    print(f"Alocação física desde 31/12 22:25:35 UTC ({elapsed/60:.1f} min)")
    for table, before in REF.items():
        size = pack["physical"](root,table)
        if size is None:
            print(table, "sem medição")
            continue
        delta = size/MIB-before
        rate = f" ritmo={delta*86400/elapsed/1024:+.2f} GiB/dia" if elapsed >= 3600 else ""
        print(table, f"{size/MIB:.3f} MiB variação={delta:+.3f} MiB"+rate)


def normalize(kind, meta):
    fields = parity["TABLES"][kind][4].split()
    return tuple(value.quantize(Decimal("0.000001"),rounding=ROUND_HALF_UP)
                 if value is not None and field.endswith(("latitude","longitude")) else value
                 for field,value in zip(fields,meta))


def assess(kind, maria, ch):
    if not maria or not ch or max(len(maria),len(ch)) > parity["LIMIT"]:
        return None
    a, b = (parity["group"](kind, rows) for rows in (maria,ch))
    common = a.keys() & b.keys()
    sums = attrs = rounding = 0
    for key in common:
        sums += a[key][0] != b[key][0]
        original, projected = a[key][1], b[key][1]
        if original != projected:
            if len(projected) == 1 and original == {normalize(kind, m) for m in projected}:
                rounding += 1
            else:
                attrs += 1
    return dict(chaves=len(common), so_maria=len(a)-len(common), so_ch=len(b)-len(common),
                repetidas_maria=len(maria)-len(a), contadores=sums, atributos=attrs,
                arredondadas=rounding)


def schedule(now, resume):
    anchor = datetime(2026,12,31,22,46,tzinfo=timezone.utc) if resume else now
    jobs = [((anchor-timedelta(minutes=age)).replace(second=0,microsecond=0), kind)
            for age in (30,270,510,750,990,1230) for kind in ("F2","F4")]
    return jobs[3:] if resume else jobs


def review(db, jobs):
    complete = compatible = timeouts = 0
    for minute,kind in jobs:
        label = minute.strftime("%F %R UTC")+" "+kind
        print(label,flush=True)
        started = time.monotonic()
        try:
            result = assess(kind,*parity["read"](db,kind,minute,diagnose=True))
        except Exception as exc:
            if not exc.args or exc.args[0] != 1969:
                raise
            timeouts += 1
            print(label,"INCOMPLETO MariaDB 1969, limite local de 6s",flush=True)
            if timeouts >= 2:
                print("Duas consultas excederam o limite. Encerrando para poupar o servidor.")
                break
            time.sleep(5)
            continue
        print(label,result or "INCOMPLETO (vazio ou >20000 linhas)",
              f"{time.monotonic()-started:.2f}s",flush=True)
        if result:
            complete += 1
            if not any(n for k,n in result.items() if k not in ("chaves","arredondadas")):
                compatible += 1
        time.sleep(1)
    print(f"Comparações desta execução: completas={complete}/{len(jobs)} compatíveis={compatible}/{len(jobs)} "
          f"timeouts={timeouts} incompletas={len(jobs)-complete}")
    return compatible == len(jobs)


def main():
    import pymysql
    parser = argparse.ArgumentParser()
    parser.add_argument("--resume-2246", action="store_true",
                        help="nove amostras pendentes de 31/12/2026, a partir da F4 18:16 UTC")
    args = parser.parse_args()
    if not pack["policy"]["disks"]():
        return 3
    now = datetime.now(timezone.utc)
    growth(now,Path("/var/lib/mysql/orbymon"))
    db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock",user="root",database="orbymon",
                         connect_timeout=4,read_timeout=9,charset="utf8mb4")
    good = True
    try:
        with db.cursor() as c:
            good = pack["audit"](c)
        db.rollback()
        print("Amostras Huawei. Somar todas as contribuições por chave e arredondar coordenadas CH a 6 casas.")
        good &= review(db, schedule(now, args.resume_2246))
    finally:
        db.close()
    print("Amostras compatíveis após projeção." if good else "Revisar cobertura ou diferenças.")
    return 0 if good else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("Incompleto",type(exc).__name__,exc.args[0] if exc.args and isinstance(exc.args[0],int) else "-")
        raise SystemExit(1)
