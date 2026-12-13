#!/usr/bin/env python3
"""Explicit offline rebuild: keep seven days and every existing index."""
import argparse
import datetime as dt
import os
import shutil
import subprocess
import time
import pymysql

TABLE="orby_ip_pairs_minute"
NEW=TABLE+"_7d_build"
OLD=TABLE+"_before_7d"
GIB=1024**3
TIMERS=("orbymon-ip-huawei.timer","orbymon-ip-mikrotik.timer","orbymon-history-retention.timer")
SERVICES=("orbymon-ip-huawei.service","orbymon-ip-mikrotik.service","orbymon-history-retention.service")

def ctl(*args):
    subprocess.run(["systemctl",*args],check=True)
def active(unit):
    return subprocess.run(["systemctl","is-active","--quiet",unit]).returncode==0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    m=p.add_mutually_exclusive_group()
    m.add_argument("--apply",action="store_true")
    m.add_argument("--release-old",action="store_true")
    a=p.parse_args()
    if os.geteuid()!=0: raise SystemExit("Execute como root")
    db=pymysql.connect(user="root",unix_socket="/run/mysqld/mysqld.sock",database="orbymon",
                       autocommit=True,read_timeout=3600,write_timeout=3600)
    try:
        with db.cursor() as c:
            c.execute("SET SESSION lock_wait_timeout=10")
            c.execute("SET SESSION time_zone='+00:00'")
            c.execute("SELECT DATA_LENGTH+INDEX_LENGTH FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME=%s",(TABLE,))
            row=c.fetchone()
            if not row: raise RuntimeError("Tabela ausente")
            size=int(row[0])
            available=shutil.disk_usage("/var/lib/mysql").free
            need=int(size*1.3)+100*GIB
            print("Tabela estimada %.2f GiB; livre %.2f GiB; requisito conservador %.2f GiB"%(size/GIB,available/GIB,need/GIB),flush=True)
            if a.release_old:
                c.execute("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME IN (%s,%s)",(OLD,TABLE))
                if c.fetchone()[0]!=2: raise RuntimeError("Tabela anterior ou atual ausente")
                c.execute("SELECT COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME=%s AND PARTITION_METHOD='RANGE COLUMNS'",(TABLE,))
                if not c.fetchone()[0]: raise RuntimeError("Tabela atual nao particionada")
                c.execute("DROP TABLE "+OLD)
                print("Copia anterior removida explicitamente")
                return
            if not a.apply:
                print("Apenas diagnostico; nenhum dado alterado. Aplicavel:",available>=need)
                return
            if available<need: raise RuntimeError("Espaco insuficiente; nao reconstruir")
            c.execute("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME IN (%s,%s)",(NEW,OLD))
            if c.fetchone()[0]: raise RuntimeError("Copia anterior ou construcao existente; investigar")
            c.execute("SELECT COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME=%s AND PARTITION_NAME IS NOT NULL",(TABLE,))
            if c.fetchone()[0]: raise RuntimeError("Tabela ja particionada")
            running=[u for u in TIMERS if active(u)]
            print("Timers ativos antes da manutencao:", " ".join(running),flush=True)
            for u in running: ctl("stop",u)
            # Wait for in-flight imports to commit instead of killing them.
            deadline=time.monotonic()+300
            for u in SERVICES:
                while active(u):
                    if time.monotonic()>=deadline:
                        raise RuntimeError("Servico ainda ativo; timers suspensos: "+u)
                    time.sleep(2)
            # Leave writers stopped on any failure. No automatic recovery.
            now=dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
            cutoff=now-dt.timedelta(days=7)
            day=cutoff.date()
            c.execute("CREATE TABLE "+NEW+" LIKE "+TABLE)
            parts=["PARTITION p_old VALUES LESS THAN ('%s')"%day]
            for n in range(16):
                d=day+dt.timedelta(days=n)
                parts.append("PARTITION p%s VALUES LESS THAN ('%s')"%(d.strftime("%Y%m%d"),d+dt.timedelta(days=1)))
            parts.append("PARTITION p_future VALUES LESS THAN (MAXVALUE)")
            c.execute("ALTER TABLE "+NEW+" PARTITION BY RANGE COLUMNS(bucket_utc) ("+",".join(parts)+")")
            # Keep the original readable while preventing writes during copying.
            c.execute("LOCK TABLES "+TABLE+" READ, "+NEW+" WRITE")
            try:
                c.execute("SELECT DISTINCT source FROM "+TABLE)
                sources=[x[0] for x in c.fetchall()]
                for source in sources:
                    start=cutoff
                    while start<now:
                        if shutil.disk_usage("/var/lib/mysql").free<100*GIB:
                            raise RuntimeError("Reserva atingida; original preservado")
                        end=min(start+dt.timedelta(hours=1),now)
                        c.execute("INSERT INTO "+NEW+" SELECT * FROM "+TABLE+" WHERE source=%s AND bucket_utc >= %s AND bucket_utc < %s",(source,start,end))
                        inserted=c.rowcount
                        c.execute("SELECT COUNT(*) FROM "+TABLE+" WHERE source=%s AND bucket_utc >= %s AND bucket_utc < %s",(source,start,end))
                        if c.fetchone()[0]!=inserted: raise RuntimeError("Contagem divergente")
                        print(source,start,end,inserted,flush=True)
                        start=end
                    c.execute("INSERT INTO "+NEW+" SELECT * FROM "+TABLE+" WHERE source=%s AND bucket_utc >= %s",(source,now))
                    n=c.rowcount
                    c.execute("SELECT COUNT(*) FROM "+TABLE+" WHERE source=%s AND bucket_utc >= %s",(source,now))
                    if c.fetchone()[0]!=n: raise RuntimeError("Contagem futura divergente")
            finally:
                c.execute("UNLOCK TABLES")
            # MariaDB can reject RENAME TABLE while explicit table locks are held.
            # All managed writers remain stopped through this atomic cutover.
            for u in TIMERS+SERVICES:
                if active(u): raise RuntimeError("Escritor reativado durante manutencao: "+u)
            c.execute("RENAME TABLE "+TABLE+" TO "+OLD+", "+NEW+" TO "+TABLE)
            print("Troca concluida; tabela anterior preservada. Retome os timers manualmente:", " ".join(running),flush=True)
    finally:
        db.close()
if __name__=="__main__": main()
