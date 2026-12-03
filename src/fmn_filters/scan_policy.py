"""Calibration of passive TCP findings. Known activity never suppresses evidence."""
from datetime import datetime,timedelta,timezone
from ipaddress import ip_network,ip_address
from pathlib import Path
import json
PATH=Path("/etc/orbymon/managed/scan-policy.json")
DEFAULT={"horizontal_min":5,"vertical_min":8,"extra_ports":[],"known":[]}

def validate(raw):
    if not isinstance(raw,dict): raise ValueError("Política inválida")
    out={}
    for k,lo,hi in (("horizontal_min",5,200),("vertical_min",8,200)):
        v=raw.get(k,DEFAULT[k])
        if type(v) is not int or not lo<=v<=hi: raise ValueError(f"{k}: entre {lo} e {hi}")
        out[k]=v
    ports=raw.get("extra_ports",[])
    if not isinstance(ports,list) or len(ports)>64 or any(type(p) is not int or not 1<=p<=65535 for p in ports):
        raise ValueError("Até 64 portas adicionais TCP válidas")
    out["extra_ports"]=sorted(set(ports))
    rules=raw.get("known",[])
    if not isinstance(rules,list) or len(rules)>64: raise ValueError("Até 64 atividades conhecidas")
    out["known"]=[]
    for r in rules:
        if not isinstance(r,dict): raise ValueError("Atividade inválida")
        src,dst=(ip_network(r.get(k,""),strict=True) for k in ("src","dst"))
        if src.version!=dst.version or src.prefixlen<(24 if src.version==4 else 48) or dst.prefixlen<(24 if dst.version==4 else 48):
            raise ValueError("Mesma família; prefixos mínimos /24 IPv4 ou /48 IPv6")
        direction,port,reason=r.get("direction"),r.get("port"),r.get("reason","")
        if direction not in ("in","out") or type(port) is not int or not 1<=port<=65535 or not isinstance(reason,str) or not 5<=len(reason.strip())<=200:
            raise ValueError("Informe sentido, porta e justificativa de 5–200 caracteres")
        expiry=datetime.strptime(r.get("expires",""),"%Y-%m-%d")
        if expiry>datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(days=366): raise ValueError("Validade máxima de um ano")
        rule=dict(src=str(src),dst=str(dst),direction=direction,port=port,reason=reason.strip(),expires=expiry.strftime("%Y-%m-%d"))
        if rule not in out["known"]: out["known"].append(rule)
    return out

def load(path=PATH):
    try: return validate(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError: return validate({})

def annotate(group,direction,rules,end):
    active=[(ip_network(r["src"]),ip_network(r["dst"]),r) for r in rules
            if r["direction"]==direction and end.date().isoformat()<=r["expires"]]
    pairs=set();matched=set();reasons=set()
    for row in group:
        s,d=ip_address(row["src_ip"]),ip_address(row["dst_ip"])
        k=(str(s),str(d),row["dst_port"]);pairs.add(k)
        for sn,dn,r in active:
            if s.version==sn.version and d.version==dn.version and s in sn and d in dn and row["dst_port"]==r["port"]:
                matched.add(k);reasons.add(r["reason"])
    return dict(known_pairs=len(matched),total_pairs=len(pairs),known_reasons=sorted(reasons))
