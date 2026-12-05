"""Manual bounded parallel NAT pilot, no timers or automatic backlog replay."""
import argparse,fcntl,json,os,re,shutil,signal,subprocess,sys,time,tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from . import mikrotik_nat as nat
from . import mikrotik_nat_setup as setup

ROOT=Path("/var/lib/orbymon/flows/mikrotik")
LOCK=Path("/run/lock/orbyflow-nat-batch.lock")
RESERVE=100*1024**3
WINDOW=600
WORKERS=2
MAX_FILES=4

def choose(folder,completed,now):
    pending=[];oversized=0;changed=0
    for path in Path(folder).glob("nfcapd.20*"):
        if not re.fullmatch(r"nfcapd\.20\d+",path.name) or path.is_symlink() or not path.is_file(): continue
        try: st=path.stat()
        except FileNotFoundError: continue
        age=now-st.st_mtime
        if not 60<=age<=WINDOW or st.st_size==0: continue
        old=completed.get(path.name)
        if old is not None:
            if old!=nat.identity(path,st): changed+=1
            continue
        if st.st_size>nat.MAX_FILE: oversized+=1;continue
        pending.append((st.st_mtime,path))
    if changed: raise RuntimeError("Arquivo concluído mudou; interrompa e investigue")
    pending.sort(reverse=True)
    return [p for _,p in reversed(pending[:MAX_FILES])],len(pending),oversized

def run_one(path,env):
    started=time.monotonic()
    cmd=[sys.executable,"-m","fmn_filters.mikrotik_nat","import",str(path),"--commit"]
    # Keep diagnostics in temporary files, not an unbounded PIPE or shared log.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc=subprocess.Popen(cmd,env=env,stdout=out,stderr=err,start_new_session=True)
        try:
            code=proc.wait(timeout=240)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid,signal.SIGKILL);proc.wait()
            code=124
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        def tail(f):
            f.seek(0,os.SEEK_END);f.seek(max(0,f.tell()-4096))
            value=f.read().decode("utf-8","replace")
            for k in ("ORBYMON_CH_PASSWORD","ORBYMON_DB_PASSWORD"):
                if env.get(k): value=value.replace(env[k],"[redacted]")
            return value.strip()
        result=dict(file=path.name,exit_code=code,seconds=round(time.monotonic()-started,2))
        if code:
            result["stderr_tail"]=tail(err)
            result["stdout_tail"]=tail(out)
        else:
            # Importer prints aggregate counters only, never subscriber tuples.
            result["summary"]=tail(out)
        return result

def disk_guard():
    if shutil.disk_usage("/").free<RESERVE: raise RuntimeError("Reserva mínima de 100 GiB livres atingida; piloto interrompido")

def storage(client):
    try:
        rows=client.query("SELECT table,sum(rows) AS physical_rows,sum(bytes_on_disk) AS bytes_on_disk,count() AS parts FROM system.parts WHERE active AND database='orbyflow_nat' AND table IN ('mikrotik_nat_observed','mikrotik_nat_files','mikrotik_security_files_v1') GROUP BY table")
        if rows: return rows
    except Exception:
        pass
    try:
        rows=client.query("SELECT name AS table,total_rows AS physical_rows,total_bytes AS bytes_on_disk FROM system.tables WHERE database=\'orbyflow_nat\' AND name IN (\'mikrotik_nat_observed\',\'mikrotik_nat_files\',\'mikrotik_security_files_v1\')")
        return rows or None
    except Exception:
        return None

def manifests(client,paths):
    names={p.name:nat.identity(p,p.stat()) for p in paths}
    args={"n"+str(i):name for i,name in enumerate(names)}
    placeholders=",".join("{"+k+":String}" for k in args)
    rows=client.query("SELECT file_name,file_id,records,accepted FROM "+nat.FILES+" FINAL WHERE file_name IN ("+placeholders+")",args,settings={"max_execution_time":15,"max_threads":2})
    found={}
    for r in rows:
        name=r["file_name"]
        if name not in names or r["file_id"]!=names[name] or name in found: raise RuntimeError("Manifesto divergente")
        found[name]=r
    if set(found)!=set(names): raise RuntimeError("Nem todos os arquivos possuem manifesto concluído")
    return found

def run(folder=ROOT):
    if os.geteuid()!=0: raise RuntimeError("Piloto manual: execute como root")
    disk_guard()
    writer=setup.account_env("writer")
    reader=setup.client(setup.account_env("reader"))
    setup.verify_shared()
    # Only one batch runner; do not run manual imports concurrently.
    with LOCK.open("a") as lock:
        os.chmod(LOCK,0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        done=reader.query("SELECT file_name,file_id FROM "+nat.FILES+" FINAL")
        completed={}
        for r in done:
            if r["file_name"] in completed: raise RuntimeError("Nome duplicado no manifesto")
            completed[r["file_name"]]=r["file_id"]
        paths,pending,oversized=choose(folder,completed,time.time())
        print("Pendentes elegíveis últimos 10min:",pending,"acima do limite:",oversized,flush=True)
        if len(paths)!=MAX_FILES: raise RuntimeError("São necessários quatro arquivos novos elegíveis para comparar a vazão")
        before=storage(reader)
        env=dict(os.environ,**writer)
        started=time.monotonic();results=[]
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for i in range(0,len(paths),WORKERS):
                disk_guard()
                wave=paths[i:i+WORKERS]
                result=list(pool.map(lambda p:run_one(p,env),wave))
                results.extend(result)
                for r in result: print(json.dumps(r),flush=True)
                if any(r["exit_code"] for r in result): raise RuntimeError("Falha em lote; não processar novos arquivos. Confira manifestos e diagnostique o arquivo individual.")
        elapsed=time.monotonic()-started
        found=manifests(reader,paths)
        after=storage(reader)
        summary=dict(files=len(paths),workers=WORKERS,seconds=round(elapsed,2),seconds_per_file=round(elapsed/len(paths),2),records=sum(int(r["records"]) for r in found.values()),accepted=sum(int(r["accepted"]) for r in found.values()),disk_free_gib=round(shutil.disk_usage("/").free/1024**3,2),storage_before=before,storage_after=after,notice="Medição curta; partes físicas podem variar com merges. Sem timer, sem backfill.")
        print("=== RESUMO PARALELO ===")
        print(json.dumps(summary,ensure_ascii=False,indent=2))
        # The single-file importer already validates count before manifest.
        sample=nat.verify_file(reader,paths[-1])
        print("=== CONSULTA NAT ===")
        print(json.dumps(sample,ensure_ascii=False,indent=2))
        return summary

def main():
    p=argparse.ArgumentParser(description=__doc__);p.parse_args()
    run()
if __name__=="__main__": main()
