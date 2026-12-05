"""Permanent passive MikroTik NAT ingestion, durable cursor and fail-closed backlog."""
import argparse,fcntl,json,os,shutil,stat,tempfile,time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timedelta
from pathlib import Path
from . import mikrotik_nat as nat,mikrotik_nat_batch as batch,mikrotik_nat_continuous as trial,mikrotik_nat_setup as setup

STATE=Path("/var/lib/orbymon/nat-ingest-state")
CURSOR=STATE/"cursor.json"
STATUS=STATE/"status.json"
MAX_GAP=600
OVERLAP=180
RECOVERY_MAX=24*3600
ROTATION=timedelta(seconds=30)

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

def file_slot(name):
    if not name.startswith("nfcapd.") or len(name)!=len("nfcapd.20261204143600"):
        raise ValueError("Nome de arquivo fora do padrão de rotação 30s")
    dt=datetime.strptime(name.removeprefix("nfcapd."),"%Y%m%d%H%M%S")
    if dt.second not in (0,30): raise ValueError("Arquivo fora da rotação de 30s")
    return dt

def recovery_inventory(folder,anchor,completed,now,anchor_mtime):
    """Check every closed rotation between anchor and newest closed file.
    File names are collector-local labels, not converted to UTC.
    Missing raw file is accepted only when a completed manifest exists.
    """
    first=file_slot(anchor)
    slots={}
    for p in Path(folder).glob("nfcapd.20*"):
        if p.name<anchor or p.is_symlink() or not p.is_file(): continue
        try:
            slot=file_slot(p.name)
            st=p.stat()
        except FileNotFoundError: continue
        if slot<first or now-st.st_mtime<60: continue
        if st.st_mtime<anchor_mtime: raise RuntimeError("Ordem mtime divergente: "+p.name)
        if not 0<st.st_size<=nat.MAX_FILE and p.name not in completed:
            raise RuntimeError("Arquivo fora do limite: "+p.name)
        if p.name in completed and completed[p.name]!=nat.identity(p,st):
            raise RuntimeError("Arquivo concluído alterado: "+p.name)
        slots[slot]=p.name
    if not slots: raise RuntimeError("Sem arquivos fechados para recuperar")
    latest=max(slots)
    if (latest-first).total_seconds()>RECOVERY_MAX+300: raise RuntimeError("Intervalo de recuperação acima do limite")
    missing=[];slot=first
    while slot<=latest:
        name="nfcapd."+slot.strftime("%Y%m%d%H%M%S")
        if slot not in slots and name not in completed: missing.append(name)
        slot+=ROTATION
    if missing:
        raise RuntimeError("Lacunas de arquivos fechados (%d): %s"%(len(missing),", ".join(missing[:12])))
    return len(slots),latest.strftime("%Y%m%d%H%M%S")

def init(anchor,reader,now=None,recover=False):
    now=time.time() if now is None else now
    if CURSOR.exists(): raise RuntimeError("Cursor já existe; não reinicializar")
    p=batch.ROOT/anchor
    if p.parent!=batch.ROOT or not anchor.startswith("nfcapd.20") or not anchor.removeprefix("nfcapd.").isdigit(): raise ValueError("Nome de arquivo inválido")
    if p.is_symlink() or not p.is_file(): raise RuntimeError("Arquivo de referência indisponível")
    st=p.stat()
    limit=RECOVERY_MAX if recover else MAX_GAP
    if not 60<=now-st.st_mtime<=limit: raise RuntimeError("Referência fora da janela de %d min; verificar lacuna antes de iniciar"%(limit//60))
    done=trial.load_completed(reader)
    if done.get(p.name)!=nat.identity(p,st): raise RuntimeError("Referência não consta no manifesto concluído")
    state=dict(version=1,from_ts=st.st_mtime,last_scan=now,pending={})
    if recover:
        count,latest=recovery_inventory(batch.ROOT,anchor,done,now,st.st_mtime)
        pending,large,changed,recent=trial.queue(batch.ROOT,done,st.st_mtime,now)
        if large or changed: raise RuntimeError("Arquivo inválido ou alterado durante recuperação")
        if now-(recent or st.st_mtime)>180: raise RuntimeError("Coletor sem arquivo recente")
        state.update(recovery_anchor=anchor,recovery_mtime=st.st_mtime,pending=reconcile(state,pending,done))
        print("RECUPERACAO PLANEJADA",json.dumps(dict(raw_closed=count,pending=len(pending),latest_slot=latest,oldest_age_seconds=round(now-pending[0][0],1) if pending else 0)),flush=True)
    atomic(CURSOR,state,0o600)
    print("Cursor inicializado a partir de arquivo concluído:",anchor,flush=True)

def recent_state(old,completed,folder,now):
    # Explicit test-mode cutover. Retain a short recent overlap, never reset NAT tables.
    cutoff=max(float(old["from_ts"]),now-180)
    pending,large,changed,latest=trial.queue(folder,completed,cutoff,now)
    if large or changed or not latest or now-latest>150 or not pending:
        raise RuntimeError("Retomada recente exige arquivo novo fechado, válido e recente")
    skipped=[]
    for p in Path(folder).glob("nfcapd.20*"):
        if p.is_symlink() or not p.is_file(): continue
        try: st=p.stat();file_slot(p.name)
        except (FileNotFoundError,ValueError): continue
        if old["from_ts"]<=st.st_mtime<cutoff and p.name not in completed:
            skipped.append(p.name)
    abandoned=sorted(name for name,fid in old["pending"].items()
                     if completed.get(name)!=fid and name not in {p.name for _,p in pending})
    gap=dict(previous_from_ts=old["from_ts"],previous_last_scan=old["last_scan"],
             resume_from_ts=cutoff,recorded_at=now,raw_unimported_count=len(skipped),
             raw_first=min(skipped) if skipped else None,raw_last=max(skipped) if skipped else None,
             abandoned_pending=abandoned,notice="Contagem de arquivos brutos ainda presentes, não garantia de cobertura")
    state=dict(version=1,from_ts=cutoff,last_scan=now,pending=reconcile({"pending":{}},pending,completed),
               test_cutover=gap)
    return state,gap

def resume_recent(reader):
    trial.guard()
    old=read_cursor()
    now=time.time()
    state,gap=recent_state(old,trial.load_completed(reader),batch.ROOT,now)
    backup=STATE/("cursor.before-test-cutover.%d.json"%time.time_ns())
    atomic(backup,old,0o600)
    atomic(CURSOR,state,0o600)
    status("prepared",test_cutover=gap)
    print("CURSOR ANTERIOR PRESERVADO:",backup,flush=True)
    print("LACUNA DE TESTE REGISTRADA:",json.dumps(gap,ensure_ascii=False),flush=True)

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
            recovering=bool(state.get("recovery_anchor"))
            if recovering:
                recovery_inventory(batch.ROOT,state["recovery_anchor"],done,now,state["recovery_mtime"])
                if lag>RECOVERY_MAX: raise RuntimeError("Fila de recuperação acima de 24 horas")
                if lag<=MAX_GAP:
                    state.pop("recovery_anchor");state.pop("recovery_mtime")
                    recovering=False
                    print("RECUPERACAO CONCLUIDA: fila dentro da janela operacional",flush=True)
            elif lag>MAX_GAP: raise RuntimeError("Fila atrasada além de 10 minutos")
            if now-(latest or state["from_ts"])>180: raise RuntimeError("Sem arquivo fechado recente por mais de 180s")
            # Persist all observed pending files BEFORE starting workers. Advance only
            # beyond files already completed, retaining overlap for late discovery.
            floor=min(now-OVERLAP,pending[0][0] if pending else now)
            state.update(from_ts=max(state["from_ts"],floor),last_scan=now,pending=current)
            atomic(CURSOR,state,0o600)
            report=dict(recovering=recovering,files=count,records=records,accepted=accepted,pending=len(pending),oldest_age_seconds=lag,disk_free_gib=round(shutil.disk_usage("/").free/1024**3,2))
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
    group=p.add_mutually_exclusive_group()
    group.add_argument("--init-from",help="Nome de arquivo já concluído (somente primeira ativação)")
    group.add_argument("--recover-from",help="Recuperar intervalo de até 24h a partir de arquivo concluído, sem ignorar lacunas")
    group.add_argument("--resume-recent-accept-gap",action="store_true",help="Somente homologação: preservar cursor anterior e iniciar dos arquivos recentes, aceitando lacuna registrada")
    a=p.parse_args()
    if os.geteuid()!=0: raise RuntimeError("Execute como root")
    STATE.mkdir(mode=0o755,parents=True,exist_ok=True)
    st=STATE.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022: raise RuntimeError("Diretório de estado inseguro")
    with batch.LOCK.open("a") as lock:
        os.chmod(batch.LOCK,0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.init_from or a.recover_from:
            init(a.init_from or a.recover_from,setup.client(setup.account_env("reader")),recover=bool(a.recover_from));return
        if a.resume_recent_accept_gap:
            resume_recent(setup.client(setup.account_env("reader")));return
        try: run()
        except Exception as exc:
            status("failed",error_type=type(exc).__name__)
            raise
if __name__=="__main__": main()
