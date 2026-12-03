"""Optional public-IP PTR query using local resolver; bounded cache, no forward probing."""
import ipaddress,shutil,subprocess,sqlite3,os,time
from pathlib import Path
TTL=21600
MAX=1024

def lookup(ip,root,refresh=False):
    addr=ipaddress.ip_address(ip)
    if not addr.is_global: return dict(status="IP não público: PTR externo não consultado",names=[])
    path=Path(root)/"ptr-cache.sqlite"
    if not refresh and not path.exists(): return dict(status="Ainda não consultado",names=[])
    # Private admin state directory; never pass user-supplied shell syntax.
    fd=os.open(path,os.O_CREAT|os.O_RDWR,0o600);os.close(fd)
    with sqlite3.connect(path,timeout=2) as db:
        db.execute("CREATE TABLE IF NOT EXISTS ptr(ip TEXT PRIMARY KEY, stamp INTEGER, status TEXT, names TEXT)")
        row=db.execute("SELECT stamp,status,names FROM ptr WHERE ip=?",(str(addr),)).fetchone()
        now=int(time.time())
        if row and now-row[0]<TTL:
            return dict(status=row[1],names=row[2].splitlines(),cached=True)
        if not refresh: return dict(status="Cache expirado ou ainda não consultado",names=[])
        binary=shutil.which("dig")
        if not binary: return dict(status="dig indisponível; instale dnsutils",names=[])
        try:
            result=subprocess.run([binary,"-x",str(addr),"+time=2","+tries=1","+noall","+answer","+comments"],capture_output=True,text=True,timeout=4,check=False)
            text=result.stdout[:8192]
            if result.returncode!=0 or "status: NOERROR" not in text and "status: NXDOMAIN" not in text:
                return dict(status="Consulta DNS indisponível",names=[])
            names=[]
            for line in text.splitlines():
                fields=line.split()
                if len(fields)==5 and fields[3]=="PTR":
                    names.append(fields[4][:253])
            names=sorted(set(names))[:10]
            status="PTR observado" if names else "Sem PTR na resposta DNS"
            db.execute("INSERT OR REPLACE INTO ptr VALUES (?,?,?,?)",(str(addr),now,status,"\n".join(names)))
            db.execute("DELETE FROM ptr WHERE stamp<?",(now-TTL,))
            db.execute("DELETE FROM ptr WHERE ip IN (SELECT ip FROM ptr ORDER BY stamp DESC,ip LIMIT -1 OFFSET ?)",(MAX,))
            return dict(status=status,names=names,cached=False)
        except (OSError,subprocess.TimeoutExpired):
            return dict(status="Consulta DNS indisponível",names=[])
