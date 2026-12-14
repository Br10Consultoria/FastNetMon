"""Optional Zabbix API read-only CGNAT telemetry. No direct CCR calls."""
import argparse
import json
import math
import re
import time
from datetime import datetime,timezone,timedelta
from pathlib import Path
from urllib.request import Request,build_opener,HTTPRedirectHandler
from urllib.parse import urlsplit
from . import snmp_inventory as inv

CONFIG=Path("/etc/orbymon/cgnat-zabbix.json")
ROLES={"cpu_pct","memory_pct","connections","connections_max"}
MAX_RESPONSE=65536

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def validate(cfg):
    if not isinstance(cfg,dict) or set(cfg)!={"url","token_file","items"}:
        raise ValueError("Zabbix config fields")
    url=urlsplit(cfg["url"])
    if url.scheme!="https" or not url.hostname or url.username or url.password or url.query or url.fragment or not url.path.endswith("/api_jsonrpc.php"):
        raise ValueError("HTTPS Zabbix API URL required")
    if not isinstance(cfg["token_file"],str) or not cfg["token_file"].startswith("/"):
        raise ValueError("absolute token file required")
    items=cfg["items"]
    if (not isinstance(items,dict) or "cpu_pct" not in items or set(items)-ROLES
        or any(not isinstance(v,str) or not re.fullmatch(r"[1-9][0-9]{0,19}",v) for v in items.values())
        or len(set(items.values()))!=len(items)):
        raise ValueError("explicit unique numeric Zabbix item IDs required")
    return cfg

def fetch(cfg):
    p=Path(cfg["token_file"])
    if p.stat().st_mode & 0o007 or p.stat().st_size>1024:
        raise ValueError("private token file required")
    token=p.read_text().strip()
    if not re.fullmatch(r"[A-Za-z0-9]{16,256}",token):
        raise ValueError("invalid API token")
    body=dict(jsonrpc="2.0",id=1,method="item.get",params=dict(
        itemids=list(cfg["items"].values()),output=["itemid","lastclock","lastvalue","status","state"]))
    req=Request(cfg["url"],data=json.dumps(body).encode(),headers={
        "Content-Type":"application/json-rpc","Authorization":"Bearer "+token})
    with build_opener(NoRedirect()).open(req,timeout=8) as res:
        raw=res.read(MAX_RESPONSE+1)
    if len(raw)>MAX_RESPONSE: raise ValueError("Zabbix response too large")
    answer=json.loads(raw)
    if "error" in answer or not isinstance(answer.get("result"),list):
        raise ValueError("Zabbix API unavailable")
    return answer["result"]

def sample(cfg,rows,now):
    by_id={}
    for row in rows:
        item=str(row.get("itemid"))
        if item in by_id: raise ValueError("duplicate Zabbix item")
        by_id[item]=row
    metrics={}
    for role,item in cfg["items"].items():
        r=by_id.get(item,{})
        try:
            stamp=int(r["lastclock"]); value=float(r["lastvalue"])
            if (str(r["status"])!="0" or str(r["state"])!="0" or not 0<=now-stamp<=180
                or not math.isfinite(value) or value<0 or (role.endswith("_pct") and value>100)):
                raise ValueError("stale or invalid")
            metrics[role]=dict(state="observed",at=stamp,value=value)
        except (KeyError,ValueError,TypeError,OverflowError):
            metrics[role]=dict(state="unavailable")
    return dict(at=now,metrics=metrics)

def file_path(root,day):
    return root/("cgnat-zabbix-"+day.strftime("%Y%m%d")+".json")

def samples(root,begin,end):
    seen={}
    for day in sorted({begin.date(),end.date()}):
        for row in inv.read(file_path(root,day),[]):
            for role,m in row.get("metrics",{}).items():
                if m.get("state")=="observed" and begin.timestamp()<m["at"]<=end.timestamp():
                    seen[(role,m["at"])]=dict(role=role,**m)
    return sorted(seen.values(),key=lambda r:(r["at"],r["role"]))

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dry-run",action="store_true")
    a=p.parse_args(argv)
    if not CONFIG.exists():
        print("CGNAT Zabbix: not configured");return 0
    try:
        cfg=validate(json.loads(CONFIG.read_text()))
        now=int(time.time())
        row=sample(cfg,fetch(cfg),now)
        if not a.dry_run:
            today=datetime.fromtimestamp(now,timezone.utc).date()
            path=file_path(inv.ROOT,today)
            inv.write(path,(inv.read(path,[])+[row])[-1500:])
            cutoff=today-timedelta(days=7)
            for file in inv.ROOT.glob("cgnat-zabbix-*.json"):
                m=re.fullmatch(r"cgnat-zabbix-(\d{8})\.json",file.name)
                if m and datetime.strptime(m.group(1),"%Y%m%d").date()<cutoff: file.unlink()
        print("CGNAT Zabbix",", ".join(role+":"+m["state"] for role,m in row["metrics"].items()),flush=True)
        return int(row["metrics"]["cpu_pct"]["state"]!="observed")
    except Exception as exc:
        # Never print URLs, tokens, request payload or API error details.
        print("CGNAT Zabbix unavailable:",type(exc).__name__,flush=True)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
