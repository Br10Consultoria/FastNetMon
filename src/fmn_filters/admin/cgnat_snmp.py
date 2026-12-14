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
def oids(index,side,both=False):
    in_side=side=="input_if"
    cols=(6,7,8,9) if in_side else (10,11,12,13)
    result = [".1.3.6.1.2.1.31.1.1.1.1."+str(index),".1.3.6.1.2.1.31.1.1.1.18."+str(index)]+[
        ".1.3.6.1.2.1.31.1.1.1."+str(col)+"."+str(index) for col in cols]+[
        ".1.3.6.1.2.1.31.1.1.1.19."+str(index),".1.3.6.1.2.1.1.3.0"]
    if both:
        result += [".1.3.6.1.2.1.31.1.1.1."+str(col)+"."+str(index) for col in ((10,11,12,13) if in_side else (6,7,8,9))]
    return result

def parse_values(output,name):
    lines=output.strip().splitlines()
    if len(lines) not in (8,12): raise ValueError("if_mib_incompleto")
    actual,alias=(x.strip().strip('"') for x in lines[:2])
    if not actual or name not in (actual,alias): raise ValueError("interface_divergente")
    if any(not re.fullmatch(r"\d+",x.strip()) for x in lines[2:]):
        raise ValueError("contador_nao_numerico")
    nums=[int(x) for x in lines[2:]]
    if any(x>=2**64 for x in nums[:4]+nums[6:]) or any(x>=2**32 for x in nums[4:6]):
        raise ValueError("contador invalido")
    result=dict(if_name=actual,octets=nums[0],packets=sum(nums[1:4]),discontinuity=nums[4],uptime=nums[5])
    if len(nums)==10:
        result["opposite"]=dict(octets=nums[6],packets=sum(nums[7:10]),discontinuity=nums[4],uptime=nums[5])
    return result

def probe(device,index,side,name):
    device=inv.validate(device)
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
        result=subprocess.run(["/usr/bin/snmpget","-v"+device["version"],"-Oqv","-Ot","-t","2","-r","0",target,*oids(index,side,both=True)],
                              env=env,capture_output=True,text=True,timeout=6)
        if result.returncode: raise RuntimeError("snmpget_falhou")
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

def compare_window(report,rows):
    """Approximate same-window comparison; end-bucket flow estimates are not packet counters."""
    begin=datetime.fromisoformat(report["begin"]).replace(tzinfo=timezone.utc).timestamp()
    end=datetime.fromisoformat(report["end"]).replace(tzinfo=timezone.utc).timestamp()
    if end<=begin: raise ValueError("invalid window")
    seconds=0.0;octet_rate=0.0;packet_rate=0.0
    for r in rows:
        if r.get("state")!="observed": continue
        overlap=max(0.0,min(end,r["at"])-max(begin,r["at"]-r["seconds"]))
        seconds+=overlap
        octet_rate+=r["mbps"]*overlap
        packet_rate+=r["pps"]*overlap
    if seconds < (end-begin)*0.8 or seconds > end-begin+1:
        return dict(state="snmp_incomplete",coverage=round(seconds/(end-begin),2))
    result=dict(state="flow_incomplete" if report["state"]!="observed" else "compared",
                coverage=round(seconds/(end-begin),2),snmp_mbps=round(octet_rate/seconds,2),snmp_pps=round(packet_rate/seconds,1))
    if report["state"]!="observed": return result
    mins=report.get("minutes",[])
    if len(mins)!=int((end-begin)/60):
        result["state"]="flow_minutes_incomplete";return result
    fm=sum(r["mbps"] for r in mins)/len(mins)
    fp=sum(r["pps"] for r in mins)/len(mins)
    result.update(flow_mbps=round(fm,2),flow_pps=round(fp,1),
                  mbps_ratio=round(fm/result["snmp_mbps"],2) if result["snmp_mbps"] else None,
                  pps_ratio=round(fp/result["snmp_pps"],2) if result["snmp_pps"] else None)
    return result

def run(root=ROOT):
    cfg=load()
    inventory=inv.read(root/"snmp-devices.json",{"devices":{},"bound":""})
    key=inventory.get("bound","");device=inventory["devices"].get(key)
    now=datetime.now(timezone.utc);stamp=now.timestamp()
    for face in cfg["interfaces"]:
        index=face["index"]
        statefile=root/("cgnat-counter-%d-state.json"%index)
        daily=path(root,index,now.date())
        rows=inv.read(daily,[])
        yesterday=inv.read(path(root,index,(now-timedelta(days=1)).date()),[])
        if not device:
            result=dict(at=stamp,state="unavailable",reason="sem_dispositivo_vinculado")
        else:
            try:
                counters=probe(device,index,face["side"],face["name"])
                identity=[key,device["address"],device["version"],counters.pop("if_name"),face["side"]]
                opposite=counters.pop("opposite",None)
                new=dict(at=stamp,identity=identity,**counters)
                previous=inv.read(statefile,{})
                history=yesterday+rows
                result=dict(at=stamp,identity=identity,**delta(previous,new,history))
                if opposite is not None:
                    other_identity=identity[:-1]+["output_if" if face["side"]=="input_if" else "input_if"]
                    other=dict(at=stamp,identity=other_identity,**opposite)
                    new["opposite"]=other
                    result["opposite"]=dict(at=stamp,identity=other_identity,
                        **delta(previous.get("opposite"),other,[r["opposite"] for r in history if "opposite" in r]))
                    result["both_directions_anomalous"]=bool(result.get("anomaly") and result["opposite"].get("anomaly"))
                inv.write(statefile,new)
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
                safe={"if_mib_incompleto","interface_divergente","contador_nao_numerico","snmpget_falhou"}
                reason=str(exc) if str(exc) in safe else type(exc).__name__
                result=dict(at=stamp,state="unavailable",reason=reason)
        inv.write(daily,(rows+[result])[-1500:])
        print("CGNAT SNMP",index,result["state"],"anomalia",result.get("anomaly",False),"motivo",result.get("reason","-"),flush=True)
    cutoff=now.date()-timedelta(days=7)
    for p in root.glob("cgnat-counter-*.json"):
        m=re.fullmatch(r"cgnat-counter-\d+-(\d{8})\.json",p.name)
        if m and datetime.strptime(m.group(1),"%Y%m%d").date()<cutoff: p.unlink()
if __name__=="__main__": run()
