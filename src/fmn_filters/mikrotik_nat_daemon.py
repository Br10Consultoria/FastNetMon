"""Permanent passive MikroTik NAT ingestion, durable cursor and fail-closed backlog."""
import argparse,fcntl,json,os,shutil,stat,tempfile,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from . import mikrotik_nat as nat,mikrotik_nat_batch as batch,mikrotik_nat_continuous as trial,mikrotik_nat_setup as setup

STATE=Path("/var/lib/orbymon/nat-ingest-state")
CURSOR=STATE/"cursor.json"
STATUS=STATE/"status.json"
MAX_GAP=600
OVERLAP=180

def atomic(path,obj,mode):
    fd,tmp=tempfile.mkstemp(prefix=".nat-",dir=path.parent)
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),mode)
            json.dump(obj,f,sort_keys=True);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally: Path(tmp).unlink(missing_ok=True)

def read_cursor(path=CURSOR):
    data=json.loads(path.read_text())
    if data.get("version")!=1 or not isinstance(data.get("pending"),dict): raise RuntimeError("Cursor NAT inválido")
    return data

def reconcile(state,pending,completed):
    """Previously observed files must still be present or have a valid manifest."""
    current={p.name:nat.identity(p,p.stat()) for _,p in pending}
    for name,fid in state["pending"].items():
        if current.get(name)!=fid and completed.get(name)!=fid:
            raise RuntimeError("Arquivo pendente ausente/alterado: "+name)
    return current

def init(anchor,reader,now=None):
    now=time.time() if now is None else now
    if CURSOR.exists(): raise RuntimeError("Cursor já existe; não reinicializar")
    p=batch.ROOT/anchor
    if p.parent!=batch.ROOT or not anchor.startswith("nfcapd.20") or not anchor.removeprefix("nfcapd.").isdigit(): raise ValueError("Nome de arquivo inválido")
    if p.is_symlink() or not p.is_file(): raise RuntimeError("Arquivo de referência indisponível")
    st=p.stat()
    if not 60<=now-st.st_mtime<=MAX_GAP: raise RuntimeError("Referência fora da janela de 10 min; verificar lacuna antes de iniciar")
    done=trial.load_completed(reader)
    if done.get(p.name)!=nat.identity(p,st): raise RuntimeError("Referência não consta no manifesto concluído")
    atomic(CURSOR,dict(version=1,from_ts=st.st_mtime,last_scan=now,pending={}),0o600)
    print("Cursor inicializado a partir de arquivo concluído:",anchor,flush=True)

def status(state,**kw):
    atomic(STATUS,dict(state=state,updated_at=time.time(),**kw),0o644)

def run():
    trial.guard()
    writer=setup.account_env("writer");reader=setup.client(setup.account_env("reader"))
    setup.verify_shared()
    state=read_cursor()
    done=trial.load_completed(reader);env=dict(os.environ,**writer)
    count=records=accepted=0;last_report=last_refresh=0
    with ThreadPoolExecutor(max_workers=2) as pool:
        while True:
            trial.guard()
            now=time.time()
            if now-state["last_scan"]>MAX_GAP or now<state["last_scan"]-5: raise RuntimeError("Interrupção ou relógio fora da janela; verificar lacuna antes de retomar")
            if now-last_refresh>=60:
                done=trial.load_completed(reader);last_refresh=now
            pending,large,changed,latest=trial.queue(batch.ROOT,done,state["from_ts"],now)
            if large or changed: raise RuntimeError("Arquivo inválido ou alterado: "+str(large+changed))
            current=reconcile(state,pending,done)
            lag=round(now-pending[0][0],1) if pending else 0
            if lag>MAX_GAP: raise RuntimeError("Fila atrasada além de 10 minutos")
            if now-(latest or state["from_ts"])>180: raise RuntimeError("Sem arquivo fechado recente por mais de 180s")
            # Persist all observed pending files BEFORE starting workers. Advance only
            # beyond files already completed, retaining overlap for late discovery.
            floor=min(now-OVERLAP,pending[0][0] if pending else now)
            state=dict(version=1,from_ts=max(state["from_ts"],floor),last_scan=now,pending=current)
            atomic(CURSOR,state,0o600)
            report=dict(files=count,records=records,accepted=accepted,pending=len(pending),oldest_age_seconds=lag,disk_free_gib=round(shutil.disk_usage("/").free/1024**3,2))
            status("running",**report)
            if now-last_report>=60:
                print(json.dumps(dict(report,storage=batch.storage(reader)),ensure_ascii=False),flush=True);last_report=now
            if not pending:
                time.sleep(10);continue
            paths=[p for _,p in pending[:2]]
            results=list(pool.map(lambda p:batch.run_one(p,env),paths))
            for r in results: print(json.dumps(r),flush=True)
            if any(r["exit_code"] for r in results): raise RuntimeError("Falha de importação; serviço interrompido")
            for name,r in batch.manifests(reader,paths).items():
                done[name]=r["file_id"];count+=1;records+=int(r["records"]);accepted+=int(r["accepted"])
                state["pending"].pop(name,None)
            atomic(CURSOR,state,0o600)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--init-from",help="Nome de arquivo já concluído (somente primeira ativação)")
    a=p.parse_args()
    if os.geteuid()!=0: raise RuntimeError("Execute como root")
    STATE.mkdir(mode=0o755,parents=True,exist_ok=True)
    st=STATE.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022: raise RuntimeError("Diretório de estado inseguro")
    with batch.LOCK.open("a") as lock:
        os.chmod(batch.LOCK,0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.init_from:
            init(a.init_from,setup.client(setup.account_env("reader")));return
        try: run()
        except Exception:
            status("failed")
            raise
if __name__=="__main__": main()
