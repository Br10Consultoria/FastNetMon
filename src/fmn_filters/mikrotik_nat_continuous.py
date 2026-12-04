"""Supervised 30-minute NAT ingestion trial, oldest first, no historical replay."""
import argparse,fcntl,json,os,shutil,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from . import mikrotik_nat as nat,mikrotik_nat_batch as batch,mikrotik_nat_setup as setup

MAX_LAG=600
MIN_FREE=100*1024**3
def queue(folder,completed,cutoff,now):
    pending=[];oversized=[];changed=[];latest=None
    for p in Path(folder).glob("nfcapd.20*"):
        if not p.name.removeprefix("nfcapd.").isdigit() or p.is_symlink() or not p.is_file(): continue
        try: st=p.stat()
        except FileNotFoundError: continue
        if st.st_mtime<cutoff or now-st.st_mtime<60: continue
        latest=max(latest or 0,st.st_mtime)
        if p.name in completed:
            if completed[p.name]!=nat.identity(p,st): changed.append(p.name)
            continue
        if not 0<st.st_size<=nat.MAX_FILE: oversized.append(p.name);continue
        pending.append((st.st_mtime,p))
    pending.sort()
    return pending,oversized,changed,latest

def guard():
    for p in ("/","/var/lib/clickhouse",str(batch.ROOT)):
        if shutil.disk_usage(p).free<MIN_FREE: raise RuntimeError("Reserva de disco atingida em "+p)
    mem={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k,_,v=line.partition(":")
        if k=="MemAvailable": mem[k]=int(v.split()[0])
    if mem.get("MemAvailable",0)<1024**2: raise RuntimeError("Memória disponível inferior a 1 GiB")

def load_completed(reader):
    done={}
    for r in reader.query("SELECT file_name,file_id FROM "+nat.FILES+" FINAL"):
        if r["file_name"] in done: raise RuntimeError("Nome duplicado no manifesto")
        done[r["file_name"]]=r["file_id"]
    return done

def run(minutes=30,folder=batch.ROOT):
    if os.geteuid()!=0: raise RuntimeError("Piloto supervisionado: execute como root")
    guard()
    writer=setup.account_env("writer");reader=setup.client(setup.account_env("reader"))
    setup.verify_shared()
    with batch.LOCK.open("a") as lock:
        os.chmod(batch.LOCK,0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        cutoff=time.time();deadline=time.monotonic()+minutes*60
        before=batch.storage(reader)
        completed=load_completed(reader);env=dict(os.environ,**writer)
        total_files=total_records=total_accepted=0
        observed=set();last_report=0;started=time.monotonic()
        print("PILOTO INICIO UTC",time.strftime("%Y-%m-%d %H:%M:%S",time.gmtime(cutoff)),"minutos",minutes,flush=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            while time.monotonic()<deadline:
                guard()
                pending,oversized,changed,latest=queue(folder,completed,cutoff,time.time())
                if oversized or changed: raise RuntimeError("Arquivo inválido ou alterado: "+str(oversized+changed))
                observed.update(p.name for _,p in pending)
                seen={p.name for _,p in pending}
                if observed-set(completed)-seen: raise RuntimeError("Arquivo pendente desapareceu durante piloto")
                now=time.time()
                lag=round(now-pending[0][0],1) if pending else 0
                if lag>MAX_LAG: raise RuntimeError("Fila atrasada além de 10 minutos")
                if now-(latest or cutoff)>180: raise RuntimeError("Sem arquivo fechado recente por mais de 180s")
                if now-last_report>=60:
                    print(json.dumps(dict(files=total_files,records=total_records,accepted=total_accepted,pending=len(pending),oldest_age_seconds=lag,disk_free_gib=round(shutil.disk_usage("/").free/1024**3,2),storage=batch.storage(reader)),ensure_ascii=False),flush=True)
                    last_report=now
                if not pending:
                    time.sleep(min(10,max(0,deadline-time.monotonic())));continue
                paths=[p for _,p in pending[:2]]
                results=list(pool.map(lambda p:batch.run_one(p,env),paths))
                for r in results: print(json.dumps(r),flush=True)
                if any(r["exit_code"] for r in results): raise RuntimeError("Falha de importação; piloto interrompido")
                found=batch.manifests(reader,paths)
                for name,r in found.items():
                    completed[name]=r["file_id"];total_files+=1
                    total_records+=int(r["records"]);total_accepted+=int(r["accepted"])
        pending,oversized,changed,latest=queue(folder,completed,cutoff,time.time())
        if oversized or changed or observed-set(completed)-{p.name for _,p in pending}: raise RuntimeError("Cobertura final inconsistente")
        print("PILOTO FINAL",json.dumps(dict(files=total_files,records=total_records,accepted=total_accepted,elapsed_seconds=round(time.monotonic()-started,1),pending_closed=len(pending),oldest_age_seconds=round(time.time()-pending[0][0],1) if pending else 0,storage_before=before,storage_after=batch.storage(reader),notice="Somente arquivos fechados observados desde início; sem garantia de completude IPFIX, sem replay antes do início."),ensure_ascii=False),flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--minutes",type=int,default=30,choices=(10,30))
    a=p.parse_args();run(a.minutes)
if __name__=="__main__": main()
