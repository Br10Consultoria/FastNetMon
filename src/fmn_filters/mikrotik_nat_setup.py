"""Root-only setup for an isolated MikroTik NAT pilot. No restart or shared credential changes."""
import hashlib,os,re,secrets,stat,tempfile,time,grp
from pathlib import Path
from .clickhouse import Client,ClickHouseError
from .mikrotik_nat import schema,TABLE,FILES

DB="orbyflow_nat"
BASE=Path("/etc/orbymon")
XML=Path("/etc/clickhouse-server/users.d/orbyflow-nat.xml")
ACCOUNTS={
    "admin":("orbyflow_nat_admin","GRANT CREATE DATABASE, CREATE TABLE, SELECT ON orbyflow_nat.*"),
    "writer":("orbyflow_nat_writer","GRANT SELECT, INSERT ON orbyflow_nat.*"),
    "reader":("orbyflow_nat_reader","GRANT SELECT ON orbyflow_nat.*"),
}
def read_env(path):
    p=Path(path)
    return dict(line.split("=",1) for line in p.read_text().splitlines() if "=" in line and not line.lstrip().startswith("#"))

def atomic_new(path,data,mode,gid=0):
    if path.exists() or path.is_symlink(): raise RuntimeError("Arquivo já existe: "+str(path))
    fd,tmp=tempfile.mkstemp(prefix=".nat-",dir=path.parent)
    try:
        os.fchmod(fd,mode);os.fchown(fd,0,gid)
        with os.fdopen(fd,"w") as out: out.write(data)
        # Link is atomic and refuses replacement of an existing path.
        os.link(tmp,path)
    finally: Path(tmp).unlink(missing_ok=True)

def account_env(role):
    user,_=ACCOUNTS[role];p=BASE/("clickhouse-nat-"+role+".env")
    if not p.exists():
        atomic_new(p,"ORBYMON_CH_URL=http://127.0.0.1:8123\nORBYMON_CH_USER="+user+"\nORBYMON_CH_PASSWORD="+secrets.token_hex(24)+"\nORBYMON_CH_DATABASE="+DB+"\n",0o600)
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o600: raise RuntimeError("Permissões inesperadas: "+str(p))
    e=read_env(p)
    if e.get("ORBYMON_CH_USER")!=user or e.get("ORBYMON_CH_DATABASE")!=DB or e.get("ORBYMON_CH_URL")!="http://127.0.0.1:8123" or not re.fullmatch("[0-9a-f]{48}",e.get("ORBYMON_CH_PASSWORD","")): raise RuntimeError("Credencial NAT inesperada")
    return e

def xml_text(envs,with_index=True,with_ttl=True):
    parts=["<clickhouse><profiles><orbyflow_nat_pilot><max_threads>2</max_threads><max_memory_usage>1500000000</max_memory_usage><max_execution_time>45</max_execution_time></orbyflow_nat_pilot></profiles><users>"]
    for role,(user,grant) in ACCOUNTS.items():
        h=hashlib.sha256(envs[role]["ORBYMON_CH_PASSWORD"].encode()).hexdigest()
        extra="<query>GRANT ALTER ADD INDEX ON orbyflow_nat.mikrotik_nat_observed</query>" if role=="admin" and with_index else ""
        if role=="admin" and with_ttl:
            extra+="".join("<query>GRANT ALTER TTL ON orbyflow_nat."+table+"</query>" for table in (TABLE,FILES,"mikrotik_security_files_v1"))
        parts.append("<"+user+"><password_sha256_hex>"+h+"</password_sha256_hex><networks><ip>127.0.0.1</ip></networks><profile>orbyflow_nat_pilot</profile><quota>default</quota><grants><query>"+grant+"</query>"+extra+"</grants></"+user+">")
    return "\n".join(parts+["</users></clickhouse>",""])

def client(env,bootstrap=False):
    c=Client.from_env(env,timeout=50)
    if c is None: raise RuntimeError("Ambiente ClickHouse ausente")
    if bootstrap: c.database=""
    return c

def denied(c,table):
    try: c.query("SELECT count() FROM "+table+" WHERE 0")
    except ClickHouseError as exc:
        if "Code: 497" in str(exc) or "ACCESS_DENIED" in str(exc): return
        raise RuntimeError("Não foi possível comprovar isolamento de "+c.user) from None
    raise RuntimeError("Acesso indevido de "+c.user+" a "+table)

def verify_shared():
    for name in ("clickhouse-admin.env","clickhouse.env","clickhouse-reader.env"):
        c=client(read_env(BASE/name))
        c.query("SELECT currentUser()")
        for table in (TABLE,FILES): denied(c,DB+"."+table)
        print("Isolamento OK:",c.user)
    env=read_env(BASE/"grafana-clickhouse.env")
    c=Client("http://127.0.0.1:8123","orbyflow_grafana",env["ORBYFLOW_CH_GRAFANA_PASSWORD"],"orbyflow")
    c.query("SELECT currentUser()")
    for table in (TABLE,FILES): denied(c,DB+"."+table)
    print("Isolamento OK:",c.user)

def run():
    if os.geteuid()!=0: raise RuntimeError("Execute como root")
    if not (XML.parent/"orbyflow.xml").is_file(): raise RuntimeError("Instalação ClickHouse OrbyFlow não encontrada")
    envs={role:account_env(role) for role in ACCOUNTS}
    expected=xml_text(envs)
    if XML.exists():
        st=XML.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o640: raise RuntimeError("Config NAT existente insegura")
        current=XML.read_text()
        if current!=expected:
            if current not in (xml_text(envs,with_index=False,with_ttl=False),xml_text(envs,with_ttl=False)): raise RuntimeError("Config NAT existente diverge; não substituída")
            backup=XML.with_suffix(".xml.pre-index.bak")
            if not backup.exists(): atomic_new(backup,current,0o600)
            fd,tmp=tempfile.mkstemp(prefix=".nat-index-",dir=XML.parent)
            try:
                with os.fdopen(fd,"w") as f:
                    os.fchmod(f.fileno(),0o640);os.fchown(f.fileno(),0,grp.getgrnam("clickhouse").gr_gid)
                    f.write(expected);f.flush();os.fsync(f.fileno())
                os.replace(tmp,XML)
            finally: Path(tmp).unlink(missing_ok=True)
    else: atomic_new(XML,expected,0o640,grp.getgrnam("clickhouse").gr_gid)
    admin=client(envs["admin"],bootstrap=True)
    for i in range(30):
        try: admin.query("SELECT currentUser()");break
        except ClickHouseError:
            if i==29: raise RuntimeError("Novos usuários não carregados; confira log do ClickHouse. Sem restart automático.") from None
            time.sleep(1)
    admin.execute("CREATE DATABASE IF NOT EXISTS "+DB)
    for sql in schema(DB): admin.execute(sql)
    for i in range(30):
        try:
            admin.execute("ALTER TABLE "+DB+"."+TABLE+" ADD INDEX IF NOT EXISTS ix_file_id file_id TYPE bloom_filter(0.01) GRANULARITY 1")
            break
        except ClickHouseError as exc:
            if i==29 or ("ACCESS_DENIED" not in str(exc) and "Code: 497" not in str(exc)): raise
            time.sleep(1)
    verify_shared()
    for role in ("writer","reader"):
        c=client(envs[role]);c.query("SELECT count() FROM "+TABLE+" WHERE 0")
        c.query("SELECT count() FROM "+FILES+" WHERE 0")
        denied(c,"orbyflow.orby_ip_pairs_minute")
        print("Conta NAT OK:",c.user)
    print("Banco NAT pronto. Nenhum arquivo importado; sem timer.")
if __name__=="__main__": run()
