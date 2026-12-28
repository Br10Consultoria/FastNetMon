"""Read-only bounded IPFIX capability inspection. No database writes, no router access."""
import argparse,json,os,subprocess,time
from collections import Counter
from ipaddress import ip_address,ip_network
from pathlib import Path
from .nfdump_compat import resolve_nfdump

PRIVATE=tuple(ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10"))
def inside(value):
    try:
        a=ip_address(str(value))
        return any(a.version==n.version and a in n for n in PRIVATE)
    except ValueError: return False

def inspect(records):
    fields=Counter();stats=Counter()
    for row in records:
        if not isinstance(row,dict): continue
        stats["records"]+=1
        for k,v in row.items():
            fields[k]+=int(v is not None and v!="")
        src=next((row[k] for k in ("src_ip","src4_addr","src6_addr","srcip") if row.get(k)),None)
        dst=next((row[k] for k in ("dst_ip","dst4_addr","dst6_addr","dstip") if row.get(k)),None)
        if inside(src): stats["private_src"]+=1
        if inside(dst): stats["private_dst"]+=1
        for k in ("src_port","dst_port"):
            try:
                if 1<=int(row.get(k,0))<=65535: stats[k]+=1
            except (ValueError,TypeError): pass
        stats["type:"+str(row.get("type","unknown"))[:30]]+=1
    return dict(stats),dict(sorted(fields.items()))

def run(folder,limit=1000,files=3):
    folder=Path(folder)
    if not folder.is_dir(): raise FileNotFoundError(str(folder))
    now=time.time()
    paths=[]
    for p in folder.glob("nfcapd.20*"):
        if not p.is_file() or not p.name.removeprefix("nfcapd.").isdigit(): continue
        st=p.stat()
        if st.st_size>0 and now-st.st_mtime>=60: paths.append((st.st_mtime,p,st.st_size))
    paths.sort(reverse=True)
    print("Arquivos fechados:",len(paths))
    if not paths: raise RuntimeError("Nenhum arquivo fechado disponível")
    for _,p,size in paths[:files]:
        print("Arquivo:",p.name,"MiB:",round(size/1048576,2))
        before=p.stat()
        cp=subprocess.run([resolve_nfdump(),"-r",str(p),"-c",str(limit),"-o","json"],capture_output=True,text=True,check=True,timeout=30,env=dict(os.environ,TZ="UTC"))
        after=p.stat()
        if (before.st_mtime_ns,before.st_size)!=(after.st_mtime_ns,after.st_size): raise RuntimeError("Arquivo mudou durante leitura")
        raw=json.loads(cp.stdout)
        if not isinstance(raw,list) or len(raw)>limit: raise RuntimeError("Saída JSON fora do limite esperado")
        stats,fields=inspect(raw)
        print("Contagens:",json.dumps(stats,sort_keys=True))
        print("Campos presentes:",json.dumps(fields,sort_keys=True))
    print("Amostra limitada aos primeiros registros de cada arquivo; não comprova cobertura de NAT nem ausência de campos no restante.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--folder",default="/var/lib/orbymon/flows/mikrotik")
    p.add_argument("--records",type=int,default=1000)
    p.add_argument("--files",type=int,default=3)
    a=p.parse_args()
    if not 1<=a.records<=2000 or not 1<=a.files<=3: p.error("1-2000 registros, 1-3 arquivos")
    run(a.folder,a.records,a.files)
if __name__=="__main__": main()
