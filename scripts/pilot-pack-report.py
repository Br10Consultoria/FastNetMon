"""Leitura do piloto c14e7ff. Referência do volume de dados em 31/12 às 18h36 BRT."""
from datetime import datetime, timezone
from pathlib import Path
import runpy
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
policy = runpy.run_path(str(HERE/"pilot-storage-review.py"))
unpack = runpy.run_path(str(HERE/"traffic_pack.py"))["unpack_traffic"]
START = datetime(2026, 12, 31, 21, 36, 13, tzinfo=timezone.utc)
GIB = 1024**3


def physical(root, name):
    files = [root/(name+".ibd"), *root.glob(name+"#*ibd")]
    blocks = [p.stat().st_blocks for p in files if p.is_file() and not p.is_symlink()]
    return sum(blocks)*512 if blocks else None


def trend(now, used):
    elapsed = (now-START).total_seconds()
    change = used-137.001
    print(f"Variação líquida no volume desde 21:36:13 UTC de 31/12/2026 {change:+.3f} GiB em {elapsed/60:.1f} min")
    if elapsed >= 3600:
        print(f"Ritmo extrapolado do intervalo {change*86400/elapsed:.2f} GiB/dia. Inclui rotações e demais serviços.")
    else:
        print("Menos de uma hora desde a referência. Sem extrapolação.")


def audit(c):
    c.execute("SET SESSION time_zone='+00:00', max_statement_time=5,lock_wait_timeout=2")
    c.execute("START TRANSACTION READ ONLY")
    c.execute("SELECT MIN(created_at),MAX(created_at),COUNT(*),SUM(flows),SUM(nrows),"
              "SUM(raw_bytes),SUM(packed_bytes) FROM orby_traffic_pack_v1 WHERE restored=0")
    start, end, batches, flows, rows, raw, packed = c.fetchone()
    if not batches:
        print("Nenhum lote pendente")
        return False
    print("UTC",start,"até",end,"lotes",batches,"fluxos",flows,"grupos",rows)
    print(f"JSON {raw/1048576:.3f} MiB zlib {packed/1048576:.3f} MiB redução {100*(1-packed/raw):.2f}%")
    c.execute("""SELECT COUNT(*),COUNT(p.id),SUM(p.id IS NULL AND f.flow_count>0),
                  SUM(p.id IS NOT NULL AND (f.file_size<>p.file_size OR f.file_mtime_ns<>p.mtime_ns
                                           OR f.flow_count<>p.flows))
                 FROM orby_ingested_files f FORCE INDEX (ix_ingested_at)
                 LEFT JOIN orby_traffic_pack_v1 p ON p.file_name=CONVERT(f.file_name USING utf8mb4) COLLATE utf8mb4_unicode_ci
                 WHERE f.source='huawei' AND f.ingested_at>=COALESCE((SELECT MIN(f2.ingested_at) FROM orby_ingested_files f2 WHERE f2.source='huawei' AND f2.file_name=BINARY (SELECT file_name FROM orby_traffic_pack_v1 WHERE restored=0 ORDER BY id LIMIT 1)),%s)""",(start,))
    total, linked, missing, mismatch = c.fetchone()
    print("Checkpoints desde o primeiro lote",total,"com lote",linked,
          "não vazios sem lote",missing,"divergentes",mismatch)
    c.execute("""SELECT payload,digest,flows,nrows,packed_bytes FROM orby_traffic_pack_v1
                 WHERE restored=0 ORDER BY id DESC LIMIT 5""")
    recent = c.fetchall()
    for blob,digest,count,n,size in recent:
        if len(blob)!=size or len(unpack(blob,digest,count))!=n:
            raise ValueError("lote")
    print("Lotes recentes com restauração confirmada em memória",len(recent))
    c.execute("SELECT TIMESTAMPDIFF(SECOND,%s,UTC_TIMESTAMP())",(end,))
    age = c.fetchone()[0]
    print("Idade do último lote em segundos",age)
    return linked == batches and not missing and not mismatch and 0 <= age <= 300


def main():
    import pymysql
    if not policy["disks"]():
        return 3
    root = Path("/var/lib/mysql/orbymon")
    trend(datetime.now(timezone.utc),shutil.disk_usage(root).used/GIB)
    for name in (*policy["TABLES"],"orby_traffic_pack_v1"):
        size = physical(root,name)
        print(name,"alocado",f"{size/1048576:.3f} MiB" if size is not None else "indisponível")
    db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock",user="root",database="orbymon",
                         connect_timeout=4,read_timeout=8)
    try:
        with db.cursor() as c:
            ok = audit(c)
    finally:
        db.rollback()
        db.close()
    log = subprocess.check_output(["journalctl","-q","--no-pager","-o","cat","--since","1 hour ago",
                                   "-u","orbymon-traffic-huawei.service","-n","2000"],
                                  text=True,timeout=12)
    print("Última hora, tentativas de retorno após erro",log.count("retorno ao original"),
          "lotes originais por metadados ou frações",log.count("original metadados"))
    return 0 if ok and "retorno ao original" not in log else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("Relatório incompleto",type(exc).__name__,exc.args[0] if exc.args and isinstance(exc.args[0],int) else "-")
        raise SystemExit(1)
