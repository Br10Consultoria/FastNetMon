"""Small read-only IF-MIB counter probe on the already bound Huawei. No walks."""
from datetime import datetime,timezone,timedelta
from pathlib import Path
from statistics import median
from ipaddress import ip_address
import json,os,re,subprocess,tempfile
from . import snmp_inventory as inv
from ..cgnat_outbound import load

ROOT=inv.ROOT
# IF-MIB 64-bit octets, unicast, multicast and broadcast; discontinuity; sysUpTime.
def oids(index,side):
    in_side=side=="input_if"
    cols=(6,7,8,9) if in_side else (10,11,12,13)
    return [".1.3.6.1.2.1.31.1.1.1.1."+str(index)]+[
        ".1.3.6.1.2.1.31.1.1.1."+str(col)+"."+str(index) for col in cols]+[
        ".1.3.6.1.2.1.31.1.1.1.19."+str(index),".1.3.6.1.2.1.1.3.0"]

def parse_values(output,name):
    lines=output.strip().splitlines()
    if len(lines)!=7 or lines[0].strip('"')!=name or any(not re.fullmatch(r"\d+",x.strip()) for x in lines[1:]):
        raise ValueError("IF-MIB sem contadores validos ou nome divergente")
    nums=[int(x) for x in lines[1:]]
    if any(x>=2**64 for x in nums[:4]) or any(x>=2**32 for x in nums[4:]):
        raise ValueError("contador invalido")
    return dict(octets=nums[0],packets=sum(nums[1:4]),discontinuity=nums[4],uptime=nums[5])

def probe(device,index,side,name):
    addr=ip_address(device["address"])
    target="udp6:["+str(addr)+"]:161" if addr.version==6 else "udp:"+str(addr)+":161"
    with tempfile.TemporaryDirectory(prefix="orby-cgn-snmp-") as d:
        if device["version"]=="2c":
            lines=["defVersion 2c","defCommunity "+device["community"]]
        elif device["version"]=="3":
            lines=["defVersion 3","defSecurityName "+device["username"],"defSecurityLevel authPriv",
                   "defAuthType SHA","defPrivType AES","defAuthPassphrase "+device["auth"],"defPrivPassphrase "+device["privacy"]]
        else: raise ValueError("versao SNMP invalida")
        # Revalidate existing stored credentials before constructing config.
        for line in lines:
            if "\n" in line or "\r" in line: raise ValueError("configuracao SNMP invalida")
        p=Path(d)/"snmp.conf";p.write_text("\n".join(lines)+"\n");p.chmod(0o600)
        env={**os.environ,"SNMPCONFPATH":d,"HOME":d,"LC_ALL":"C"}
        result=subprocess.run(["/usr/bin/snmpget","-v"+device["version"],"-Oqv","-Ot","-t","2","-r","0",target,*oids(index,side)],
                              env=env,capture_output=True,text=True,timeout=6)
        if result.returncode: raise RuntimeError("SNMP indisponivel")
        return parse_values(result.stdout,name)

def delta(old,new,history):
    if not old or old.get("identity")!=new.get("identity"): return dict(state="warming")
    elapsed=new["at"]-old["at"]
    if not 35<=elapsed<=150: return dict(state="warming")
    if (new["uptime"]<=old["uptime"] or new["discontinuity"]!=old["discontinuity"]
        or new["octets"]<old["octets"] or new["packets"]<old["packets"]):
        return dict(state="counter_reset")
    mbps=(new["octets"]-old["octets"])*8/elapsed/1e6
    pps=(new["packets"]-old["packets"])/elapsed
    if mbps>400000 or pps>1e9: return dict(state="invalid_delta")
    recent=[r for r in history if r.get("state")=="observed" and r.get("identity")==new["identity"]
            and 0<new["at"]-r["at"]<=3600][-60:]
    bm=median(r["mbps"] for r in recent) if len(recent)>=10 else None
    bp=median(r["pps"] for r in recent) if len(recent)>=10 else None
    anomaly=bool((bm is not None and mbps>=max(2.5*bm,bm+200))
                 or (bp is not None and pps>=max(2.5*bp,bp+20000)))
    return dict(state="observed",seconds=round(elapsed,1),mbps=round(mbps,2),pps=round(pps,1),
                baseline_mbps=round(bm,2) if bm is not None else None,baseline_pps=round(bp,1) if bp is not None else None,
                anomaly=anomaly,baseline_samples=len(recent))

def path(root,index,day):
    return root/("cgnat-counter-%d-%s.json"%(index,day.strftime("%Y%m%d")))
def samples(root,index,begin,end):
    # At most two UTC days for one five-minute window.
    out=[]
    for day in sorted({begin.date(),end.date()}):
        rows=inv.read(path(root,index,day),[])
        out.extend(r for r in rows if begin.timestamp()<r["at"]<=end.timestamp())
    return sorted(out,key=lambda r:r["at"])

def run(root=ROOT):
    cfg=load()
    inventory=inv.read(root/"snmp-devices.json",{"devices":{},"bound":""})
    key=inventory.get("bound","");device=inventory["devices"].get(key)
    names=inv.bound_names(root)
    now=datetime.now(timezone.utc);stamp=now.timestamp()
    for face in cfg["interfaces"]:
        index=face["index"];name,alias=names.get(index,("",""))
        statefile=root/("cgnat-counter-%d-state.json"%index)
        daily=path(root,index,now.date())
        rows=inv.read(daily,[])
        yesterday=inv.read(path(root,index,(now-timedelta(days=1)).date()),[])
        if not device or not name or face["name"] not in (name,alias):
            result=dict(at=stamp,state="unavailable")
        else:
            try:
                identity=[key,device["address"],device["version"],name,face["side"]]
                new=dict(at=stamp,identity=identity,**probe(device,index,face["side"],name))
                result=dict(at=stamp,identity=identity,**delta(inv.read(statefile,{}),new,yesterday+rows))
                inv.write(statefile,new)
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):
                result=dict(at=stamp,state="unavailable")
        inv.write(daily,(rows+[result])[-1500:])
        print("CGNAT SNMP",index,result["state"],"anomalia",result.get("anomaly",False),flush=True)
    cutoff=now.date()-timedelta(days=7)
    for p in root.glob("cgnat-counter-*.json"):
        m=re.fullmatch(r"cgnat-counter-\d+-(\d{8})\.json",p.name)
        if m and datetime.strptime(m.group(1),"%Y%m%d").date()<cutoff: p.unlink()
if __name__=="__main__": run()
