"""Pilot: bounded streaming import of observed outbound MikroTik IPv4 NAT flows.
No router changes, no raw Huawei changes. Only completed files exposed by lookup.
"""
import argparse,hashlib,json,os,re,subprocess,tempfile,time
from collections import Counter
from functools import lru_cache
from datetime import datetime,timezone
from ipaddress import ip_address
from pathlib import Path
from .nfdump_compat import resolve_nfdump
from .mikrotik_probe import inside
from .models import timestamp
from .clickhouse import Client,NAME

TABLE="mikrotik_nat_observed"
FILES="mikrotik_nat_files"
MAX_FILE=256*1024**2
MAX_RECORDS=2000000
BATCH=20000
COLS=("file_id","row_no","private_ip","private_port","public_ip","public_port","remote_ip","remote_port","translated_dst","translated_dst_port","protocol","first_ms","last_ms","exporter","export_sysid","input_if","output_if","packets","bytes","tcp_flags")
def schema(db):
    if not NAME.fullmatch(db): raise ValueError("Banco inválido")
    return [
        """CREATE TABLE IF NOT EXISTS %s.%s (
file_id String,row_no UInt64,private_ip String,private_port UInt16,public_ip String,public_port UInt16,remote_ip String,remote_port UInt16,translated_dst String,translated_dst_port UInt16,protocol UInt8,first_ms UInt64,last_ms UInt64,exporter String,export_sysid UInt32,input_if UInt32,output_if UInt32,packets UInt64,bytes UInt64,tcp_flags String,
INDEX ix_private private_ip TYPE bloom_filter(0.01) GRANULARITY 4,
INDEX ix_remote remote_ip TYPE bloom_filter(0.01) GRANULARITY 4,
INDEX ix_file_id file_id TYPE bloom_filter(0.01) GRANULARITY 1
) ENGINE=ReplacingMergeTree
PARTITION BY toDate(toDateTime(intDiv(last_ms,1000),'UTC'))
ORDER BY (public_ip,public_port,protocol,last_ms,file_id,row_no)
TTL toDateTime(intDiv(last_ms,1000),'UTC') + INTERVAL 7 DAY DELETE
SETTINGS index_granularity=8192"""%(db,TABLE),
        """CREATE TABLE IF NOT EXISTS %s.%s (
file_id String,file_name String,file_size UInt64,mtime_ns UInt64,records UInt64,accepted UInt64,completed_at DateTime('UTC')
) ENGINE=ReplacingMergeTree ORDER BY file_id
TTL completed_at + INTERVAL 8 DAY DELETE"""%(db,FILES)]

def stream_json(stream):
    """Strict bounded JSON array parser; cursor avoids copying buffer per record."""
    dec=json.JSONDecoder();buf="";pos=0;eof=False
    ws=re.compile(r"[ \t\r\n]*")
    def fill():
        nonlocal buf,pos,eof
        if pos:
            buf=buf[pos:];pos=0
        part=stream.read(65536)
        if not part: eof=True
        buf+=part
    def peek():
        nonlocal pos
        while True:
            pos=ws.match(buf,pos).end()
            if pos<len(buf): return buf[pos]
            if eof: return ""
            fill()
    if peek()!="[": raise ValueError("Saída nfdump não é lista JSON")
    pos+=1
    if peek()!="]":
        while True:
            if peek()!="{": raise ValueError("Registro JSON inválido")
            while True:
                try: row,n=dec.raw_decode(buf,pos);break
                except json.JSONDecodeError:
                    if eof or len(buf)-pos>262144: raise ValueError("Registro JSON inválido ou acima do limite")
                    fill()
            if not isinstance(row,dict) or n-pos>262144: raise ValueError("Registro JSON inválido")
            pos=n
            yield row
            token=peek()
            if token=="]": break
            if token!=",": raise ValueError("Separador JSON inválido")
            pos+=1
    pos+=1
    if peek(): raise ValueError("Dados extras depois da lista JSON")

@lru_cache(maxsize=32768)
def cached_ip(value):
    return ip_address(value)

@lru_cache(maxsize=32768)
def cached_inside(value):
    return inside(value)

@lru_cache(maxsize=32768)
def cached_public(value):
    a=cached_ip(value)
    return a.version==4 and a.is_global and not a.is_multicast and not a.is_reserved

@lru_cache(maxsize=8192)
def cached_ms(value):
    return round(timestamp(value,True)*1000)

def uint(v,maxval):
    if isinstance(v,bool): raise ValueError("Número inválido")
    n=int(v)
    if not 0<=n<=maxval or (isinstance(v,float) and v!=n): raise ValueError("Número inválido")
    return n

def normalize(raw,now):
    if raw.get("type")!="FLOW": return None,"not_flow"
    if str(raw.get("proto")).lower() not in ("6","17","tcp","udp"): return None,"not_tcp_udp"
    try:
        if not cached_inside(raw.get("src4_addr")): return None,"not_private_ipv4"
        private=cached_ip(raw["src4_addr"]);public=cached_ip(raw["src4_xlt_ip"])
        remote=cached_ip(raw["dst4_addr"])
        if private.version!=4 or remote.version!=4 or not cached_public(raw["src4_xlt_ip"]): return None,"no_public_translation"
        sp=uint(raw["src_port"],65535);xp=uint(raw["src_xlt_port"],65535);dp=uint(raw["dst_port"],65535)
        if not min(sp,xp,dp): return None,"invalid_ports"
        if uint(raw["sampled"],2**32-1)!=0: return None,"sampled"
        first=cached_ms(raw["first"]);last=cached_ms(raw["last"])
        if first>last or last>(now+300)*1000 or last<(now-48*3600)*1000: return None,"invalid_time"
        xd=cached_ip(raw.get("dst4_xlt_ip") or "0.0.0.0")
        if xd.version!=4: return None,"invalid_translation"
        xdp=uint(raw.get("dst_xlt_port") or 0,65535)
        exporter=cached_ip(raw["ip4_router"])
        if exporter.version!=4 or exporter.is_unspecified: return None,"invalid_exporter"
        proto=6 if str(raw["proto"]).lower() in ("6","tcp") else 17
        return (str(private),sp,str(public),xp,str(remote),dp,str(xd),xdp,proto,first,last,str(exporter),uint(raw["export_sysid"],2**32-1),uint(raw["input_snmp"],2**32-1),uint(raw["output_snmp"],2**32-1),uint(raw["in_packets"],2**64-1),uint(raw["in_bytes"],2**64-1),str(raw.get("tcp_flags") or "")[:16]),"accepted"
    except (KeyError,ValueError,TypeError,OverflowError): return None,"invalid_fields"

def identity(path,st):
    return hashlib.sha256(("%s:%d:%d"%(path.name,st.st_size,st.st_mtime_ns)).encode()).hexdigest()

def import_file(path,client=None,dry_run=True):
    path=Path(path);before=path.stat();now=time.time()
    if not re.fullmatch(r"nfcapd\.20\d+",path.name) or not path.is_file() or path.is_symlink(): raise ValueError("Arquivo rotacionado inválido")
    if not 0<before.st_size<=MAX_FILE or now-before.st_mtime<60 or now-before.st_mtime>48*3600: raise ValueError("Arquivo fora de tamanho/idade do piloto")
    if not dry_run and client is None: raise ValueError("ClickHouse indisponível")
    fid=identity(path,before);stats=Counter();batch=[]
    if not dry_run:
        old=client.query("SELECT file_id FROM "+FILES+" FINAL WHERE file_name={name:String} LIMIT 2",{"name":path.name})
        if old:
            if len(old)!=1 or old[0]["file_id"]!=fid: raise RuntimeError("Nome reutilizado com outra identidade")
            print("Arquivo já concluído:",path.name);return
    started=time.monotonic()
    accumulator=None
    from . import mikrotik_incremental as inc
    if inc.ENABLE.is_file():
        try: accumulator=inc.Accumulator()
        except Exception as exc: print("Resumo incremental indisponível:",type(exc).__name__,flush=True)
    def flush():
        if batch and not dry_run: client.insert(TABLE,COLS,batch)
        batch.clear()
    with tempfile.TemporaryFile() as err:
        proc=subprocess.Popen([resolve_nfdump(),"-r",str(path),"-o","json"],stdout=subprocess.PIPE,stderr=err,text=True,encoding="utf-8",env=dict(os.environ,TZ="UTC"))
        try:
            with proc.stdout as stream:
                for idx,raw in enumerate(stream_json(stream),1):
                    if idx>MAX_RECORDS or time.monotonic()-started>180: raise RuntimeError("Limite piloto excedido; arquivo não publicado")
                    stats["total"]+=1
                    row,reason=normalize(raw,now);stats[reason]+=1
                    if row is not None:
                        if row[1]!=row[3]: stats["port_changed"]+=1
                        if accumulator is not None:
                            try: accumulator.add(row,idx)
                            except Exception as exc:
                                print("Resumo incremental interrompido:",type(exc).__name__,flush=True);accumulator=None
                        if not dry_run: batch.append((fid,idx)+row)
                        if len(batch)>=BATCH: flush()
            if proc.wait(timeout=10)!=0: raise RuntimeError("nfdump falhou")
            after=path.stat()
            if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns): raise RuntimeError("Arquivo alterado durante leitura")
            flush()
            if not dry_run:
                # FINAL deduplicates identical file_id/row_no retries before publishing.
                check=client.query("SELECT count() AS n FROM "+TABLE+" FINAL PREWHERE file_id={fid:String}",{"fid":fid},settings={"max_execution_time":30,"max_threads":2,"use_skip_indexes_if_final":1,"apply_prewhere_after_final":0,"optimize_move_to_prewhere":0,"do_not_merge_across_partitions_select_final":1,"use_skip_indexes_if_final_exact_mode":1})
                if len(check)!=1 or int(check[0]["n"])!=stats["accepted"]: raise RuntimeError("Contagem divergente; arquivo não publicado")
                if accumulator is not None:
                    try: accumulator.publish(client,fid,path.name)
                    except Exception as exc: print("Resumo incremental não publicado:",type(exc).__name__,flush=True)
                client.insert(FILES,("file_id","file_name","file_size","mtime_ns","records","accepted","completed_at"),[(fid,path.name,before.st_size,before.st_mtime_ns,stats["total"],stats["accepted"],datetime.now(timezone.utc))])
        finally:
            if proc.poll() is None: proc.kill();proc.wait()
    print("Arquivo:",path.name,"MiB:",round(before.st_size/1048576,2),"segundos:",round(time.monotonic()-started,2),"dry_run:",dry_run)
    print(json.dumps(dict(stats),sort_keys=True))
    if accumulator is not None:
        print("Resumo incremental:",json.dumps(dict(scan_groups=len(accumulator.groups),c2_groups=len(accumulator.threats),subscriber_groups=len(accumulator.subscribers),scan_state=accumulator.scan_state,c2_state=accumulator.c2_state)),flush=True)

def lookup(client,ip,port,proto,at,remote=None,remote_port=None):
    ip=str(ip_address(ip));port=uint(port,65535)
    if not port or proto not in (6,17): raise ValueError("Porta e protocolo obrigatórios")
    if not isinstance(at,str): raise ValueError("Informe timestamp ISO com offset")
    dt=datetime.fromisoformat(at.replace("Z","+00:00"))
    if dt.tzinfo is None: raise ValueError("Informe timestamp ISO com offset")
    ts=round(timestamp(at,False)*1000)
    args=dict(ip=ip,port=port,proto=proto,ts=ts)
    where="public_ip={ip:String} AND public_port={port:UInt16} AND protocol={proto:UInt8} AND first_ms<={ts:UInt64} AND last_ms>={ts:UInt64}"
    if remote:
        args["remote"]=str(ip_address(remote));where+=" AND remote_ip={remote:String}"
    if remote_port is not None:
        args["rp"]=uint(remote_port,65535);where+=" AND remote_port={rp:UInt16}"
    rows=client.query("SELECT private_ip,private_port,public_ip,public_port,remote_ip,remote_port,protocol,first_ms,last_ms,exporter,export_sysid FROM "+TABLE+" FINAL WHERE "+where+" AND file_id IN (SELECT file_id FROM "+FILES+" FINAL) ORDER BY last_ms DESC LIMIT 101",args,settings={"max_execution_time":15,"max_threads":2})
    return dict(rows=rows[:100],limited=len(rows)>100,private_ips_in_returned_sample=sorted({r["private_ip"] for r in rows[:100]}),notice="Fluxos observados somente em arquivos concluídos; não prova vigência NAT fora do intervalo nem identidade PPPoE. Resultado vazio não exclui ocorrência. Piloto sem cobertura integral.")

def verify_file(client,path):
    path=Path(path);fid=identity(path,path.stat())
    manifests=client.query("SELECT records,accepted FROM "+FILES+" FINAL WHERE file_id={fid:String}",{"fid":fid})
    if len(manifests)!=1: raise RuntimeError("Manifesto concluído ausente")
    m=manifests[0]
    sample=client.query("SELECT private_ip,private_port,public_ip,public_port,remote_ip,remote_port,protocol,first_ms,last_ms FROM "+TABLE+" FINAL WHERE file_id={fid:String} ORDER BY row_no LIMIT 1",{"fid":fid},settings={"max_execution_time":30,"max_threads":2})
    n=client.query("SELECT count() AS n FROM "+TABLE+" FINAL WHERE file_id={fid:String}",{"fid":fid},settings={"max_execution_time":30,"max_threads":2})[0]["n"]
    if int(n)!=int(m["accepted"]): raise RuntimeError("Contagem divergente")
    if not sample: raise RuntimeError("Arquivo sem tradução elegível para validar consulta")
    r=sample[0]
    at=datetime.fromtimestamp(int(r["last_ms"])/1000,timezone.utc).isoformat(timespec="milliseconds")
    result=lookup(client,r["public_ip"],int(r["public_port"]),int(r["protocol"]),at,r["remote_ip"],int(r["remote_port"]))
    matched=any(x["private_ip"]==r["private_ip"] and int(x["private_port"])==int(r["private_port"]) for x in result["rows"])
    if not matched: raise RuntimeError("Consulta não recuperou o par privado da amostra")
    return dict(records=int(m["records"]),accepted=int(m["accepted"]),stored=int(n),lookup_match=matched,lookup_limited=result["limited"],private_candidates_in_sample=len(result["private_ips_in_returned_sample"]),notice="Teste de consistência do importador; não comprova atribuição independente ao assinante.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    sub.add_parser("init")
    v=sub.add_parser("verify-file");v.add_argument("file")
    imp=sub.add_parser("import");imp.add_argument("file");imp.add_argument("--commit",action="store_true")
    look=sub.add_parser("lookup");look.add_argument("--ip",required=True);look.add_argument("--port",type=int,required=True);look.add_argument("--proto",type=int,choices=(6,17),required=True);look.add_argument("--at",required=True);look.add_argument("--remote");look.add_argument("--remote-port",type=int)
    a=p.parse_args()
    if a.action=="import" and not a.commit: import_file(a.file);return
    client=Client.from_env(timeout=45)
    if client is None: raise RuntimeError("Configure ambiente ClickHouse existente")
    if client.database!="orbyflow_nat": raise RuntimeError("Piloto NAT exige banco isolado orbyflow_nat; não use credenciais do banco de telemetria compartilhado")
    if a.action=="init":
        for sql in schema(client.database): client.execute(sql)
    elif a.action=="import": import_file(a.file,client,False)
    elif a.action=="verify-file": print(json.dumps(verify_file(client,a.file),ensure_ascii=False,indent=2))
    else: print(json.dumps(lookup(client,a.ip,a.port,a.proto,a.at,a.remote,a.remote_port),ensure_ascii=False,indent=2))
if __name__=="__main__": main()
