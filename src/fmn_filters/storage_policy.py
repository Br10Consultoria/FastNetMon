"""Seven-day data policy; root-only bounded housekeeping, independent disk guard."""
import argparse, datetime as dt, json, os, re, shutil, subprocess, time
from pathlib import Path

DAYS=7
GIB=1024**3
COLLECTORS=("orbymon-nfcapd@mikrotik.service","orbymon-nfcapd@huawei.service")
WRITERS=("orbymon-nat-ingest.service","orbymon-ip-huawei.timer","orbymon-ip-mikrotik.timer","orbymon-flow-rollup-huawei.timer")
BUCKET_TABLES=("orby_ip_pairs_minute","orby_flow_minute","orby_flow_agg_minute",
               "orby_flow_ip_minute","orby_flow_port_5m","orby_flow_remote_5m",
               "orby_nat_user_minute")
MANIFESTS=("orby_ip_ingested_files","orby_flow_ingested_files")
def sql(statement,timeout=25):
    try:
        result=subprocess.run(["mariadb","--connect-timeout=5","--batch","--skip-column-names","orbymon","-e",statement],
                              text=True,capture_output=True,timeout=timeout,check=True)
    except subprocess.CalledProcessError as exc:
        # Statements here are generated from fixed identifiers and contain no credentials.
        print("RETENCAO SQL ERRO:",(exc.stderr or "").strip()[-500:],flush=True)
        raise
    except subprocess.TimeoutExpired:
        print("RETENCAO SQL TIMEOUT:",statement[:180],flush=True)
        raise
    return result.stdout.strip()
def pressure(u):
    pct=100*u.used/(u.used+u.free) if u.used+u.free else 100
    # 100 GiB reserve for this large store, proportional on small installations.
    reserve=min(100*GIB,u.total//5)
    return pct>=85 or u.free<=reserve
def guard():
    bad=[]
    for path in ("/","/var/lib/orbymon/flows","/var/lib/mysql","/var/lib/clickhouse"):
        if Path(path).exists() and pressure(shutil.disk_usage(path)): bad.append(path)
    if not bad: return
    print("PROTECAO DE DISCO: coleta suspensa; retomada manual. "+", ".join(bad),flush=True)
    failed=[]
    for unit in COLLECTORS+WRITERS:
        if subprocess.run(["systemctl","is-active","--quiet",unit]).returncode==0:
            r=subprocess.run(["systemctl","stop",unit],timeout=35)
            if r.returncode: failed.append(unit)
    if failed: raise RuntimeError("Nao foi possivel suspender: "+",".join(failed))
def delete_batch(table,column,days,source=None,batch=5000):
    # Use the leading columns of the primary key to find a single expired bucket.
    # Manifests use their ingested_at index. Never sort a large DELETE range.
    if table in BUCKET_TABLES and column=="bucket_utc":
        index="PRIMARY"
        if (table=="orby_nat_user_minute") != (source is None):
            raise ValueError("fonte obrigatoria para tabelas por fonte")
    elif table in MANIFESTS and column=="ingested_at" and source is None:
        index={"orby_ip_ingested_files":"ix_ip_ingested_at",
               "orby_flow_ingested_files":"ix_flow_ingested_at"}[table]
    else:
        raise ValueError("tabela/coluna nao permitida")
    if batch not in (50,250,500,1000,5000): raise ValueError("lote invalido")
    if type(days) is not int or days not in (DAYS,DAYS+1): raise ValueError("retencao invalida")
    prefix=""
    if source is not None:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}",source): raise ValueError("fonte invalida")
        prefix="source='"+source+"' AND "
    expired=prefix+column+" < @retention_cutoff"
    return int(sql("SET SESSION time_zone='+00:00';"
                   "SET SESSION innodb_lock_wait_timeout=3; SET SESSION max_statement_time=6;"
                   "SET @retention_cutoff=UTC_TIMESTAMP() - INTERVAL "+str(days)+" DAY;"
                   "SET @oldest_bucket=(SELECT "+column+" FROM "+table+" FORCE INDEX ("+index+")"
                   " WHERE "+expired+" ORDER BY "+column+" LIMIT 1);"
                   "DELETE FROM "+table+" WHERE "+expired+" AND "+column+"=@oldest_bucket"
                   " LIMIT "+str(batch)+"; SELECT ROW_COUNT();",timeout=18))

def retryable_delete(exc):
    # Retry only known transient DB errors, not missing tables, syntax or grants.
    return isinstance(exc,subprocess.CalledProcessError) and bool(
        re.search(r"ERROR (?:1969|1205|1213)\b",exc.stderr or ""))

def maintain_partitions():
    rows=sql("SELECT PARTITION_NAME,PARTITION_DESCRIPTION FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME='orby_ip_pairs_minute' AND PARTITION_NAME IS NOT NULL ORDER BY PARTITION_ORDINAL_POSITION")
    if not rows: return
    parts=[line.split("\t",1) for line in rows.splitlines()]
    if not all(len(r)==2 and re.fullmatch(r"p(?:_old|_future|\d{8})",r[0]) for r in parts):
        raise RuntimeError("Particoes nao gerenciadas; revisar manualmente")
    today=dt.datetime.now(dt.timezone.utc).date()
    cutoff=today-dt.timedelta(days=7)
    expired=[]
    last=None
    for name,desc in parts:
        if name=="p_future": continue
        if not re.fullmatch(r"'\d{4}-\d{2}-\d{2}(?: 00:00:00)?'",desc):
            raise RuntimeError("Limite de particao inesperado")
        upper=dt.date.fromisoformat(desc.strip("'")[:10])
        last=upper if last is None else max(last,upper)
        if upper<=cutoff: expired.append(name)
    if expired:
        sql("SET SESSION lock_wait_timeout=3; ALTER TABLE orby_ip_pairs_minute DROP PARTITION "+",".join(expired))
        print("Particoes expiradas removidas:",",".join(expired),flush=True)
    if last and last<today+dt.timedelta(days=3) and parts[-1][0]=="p_future":
        new=[]
        while last<today+dt.timedelta(days=8):
            upper=last+dt.timedelta(days=1)
            new.append("PARTITION p"+last.strftime("%Y%m%d")+" VALUES LESS THAN ('"+str(upper)+"')")
            last=upper
        new.append("PARTITION p_future VALUES LESS THAN (MAXVALUE)")
        sql("SET SESSION lock_wait_timeout=3; ALTER TABLE orby_ip_pairs_minute REORGANIZE PARTITION p_future INTO ("+",".join(new)+")")
def prune(budget=55):
    maintain_partitions()
    # One bounded transaction per table per pass, rotating through all sources.
    available=set(sql("SHOW TABLES").splitlines())
    jobs=[]
    for table in BUCKET_TABLES:
        if table not in available: continue
        sources=[None] if table=="orby_nat_user_minute" else ("huawei","mikrotik")
        jobs.extend((table,"bucket_utc",DAYS,s) for s in sources)
    jobs.extend((t,"ingested_at",DAYS+1,None) for t in MANIFESTS if t in available)
    if jobs:
        offset=int(time.time()//300)%len(jobs)
        jobs=jobs[offset:]+jobs[:offset]
    from collections import deque
    queue=deque((job,1000) for job in jobs)
    deadline=time.monotonic()+budget
    removed=0
    errors=[]
    while queue and time.monotonic()<deadline:
        job,batch=queue.popleft()
        try:
            n=delete_batch(*job,batch=batch);removed+=n
            # Even a short bucket may be followed by more expired buckets.
            if n>0:
                queue.append((job,batch))
        except (subprocess.SubprocessError,ValueError) as exc:
            if retryable_delete(exc) and batch>50:
                smaller=250 if batch>250 else 50
                print("RETENCAO RETRY:",job[0],job[3],"lote",smaller,flush=True)
                queue.append((job,smaller))
            else:
                errors.append(job[0]+":"+type(exc).__name__)
                print("RETENCAO FALHA:",job[0],job[3],type(exc).__name__,flush=True)
        time.sleep(.15)
    print("RETENCAO SQL: removidos=%d; pendentes=%d; erros=%s"%
          (removed,len(queue),",".join(errors) or "nenhum"),flush=True)
    if errors: raise RuntimeError("Limpeza parcial; veja consultas e locks")
def clickhouse_ttl():
    from . import clickhouse as ch
    from . import mikrotik_nat_setup as ns
    shared=Path("/etc/orbymon/clickhouse-admin.env")
    settings={"materialize_ttl_after_modify":0}
    if shared.exists():
        c=ns.client(ns.read_env(shared))
        for table,col in (("flow_minute","bucket"),("orby_ip_pairs_minute","bucket_utc")):
            c.execute("ALTER TABLE orbyflow."+table+" MODIFY TTL "+col+" + INTERVAL 7 DAY DELETE",settings=settings)
            print("TTL 7d: orbyflow."+table,flush=True)
    if (ns.BASE/"clickhouse-nat-admin.env").exists():
        ns.run()
        c=ns.client(ns.account_env("admin"))
        for table,expr in (("mikrotik_nat_observed","toDateTime(intDiv(last_ms,1000),'UTC') + INTERVAL 7 DAY"),
                           ("mikrotik_nat_files","completed_at + INTERVAL 8 DAY"),
                           ("mikrotik_security_files_v1","created_at + INTERVAL 7 DAY")):
            if not c.query("SELECT name FROM system.tables WHERE database='orbyflow_nat' AND name='"+table+"'"): continue
            for attempt in range(15):
                try:
                    c.execute("ALTER TABLE orbyflow_nat."+table+" MODIFY TTL "+expr+" DELETE",settings=settings)
                    break
                except ch.ClickHouseError as exc:
                    if attempt==14 or ("ACCESS_DENIED" not in str(exc) and "Code: 497" not in str(exc)): raise
                    time.sleep(1)
            print("TTL: orbyflow_nat."+table,flush=True)
def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("guard","prune","ttl"))
    a=p.parse_args()
    if os.geteuid()!=0: raise SystemExit("Execute como root")
    {"guard":guard,"prune":prune,"ttl":clickhouse_ttl}[a.action]()
if __name__=="__main__": main()
