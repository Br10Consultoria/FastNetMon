"""Search only stored bounded Huawei evidence, not arbitrary raw files."""
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
import csv,io,re

PRESETS={"5m":5,"15m":15,"30m":30,"1h":60,"6h":360,"24h":1440,"7d":10080}
MAX_ROWS=500
FIELDS=("window_utc","if_index","state","src_ip","protocol","severity","src_port","dst_ip","dst_port","mbps","pps","first_utc","last_utc")

def filters(args,zone,now=None):
    now=(now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None,microsecond=0)
    out={k:str(args.get(k,"")).strip() for k in ("src","dst","sport","dport","proto","severity","iface","start","end")}
    out["period"]=str(args.get("period","1h"))
    if out["period"] not in (*PRESETS,"custom"): raise ValueError("Periodo invalido")
    if out["period"]=="custom":
        def dt(v):
            t=datetime.fromisoformat(v)
            if t.tzinfo is not None: raise ValueError("Use horario local")
            return t.replace(tzinfo=zone).astimezone(timezone.utc).replace(tzinfo=None)
        begin,end=dt(out["start"]),dt(out["end"])
    else: begin,end=now-timedelta(minutes=PRESETS[out["period"]]),now
    if not now-timedelta(days=7,minutes=1)<=begin<end<=now+timedelta(seconds=60) or end-begin>timedelta(days=7):
        raise ValueError("Selecione um intervalo nos ultimos sete dias")
    for k in ("src","dst"):
        if out[k]: out[k]=str(ip_address(out[k]))
    for k in ("sport","dport"):
        if not out[k]: continue
        m=re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?",out[k])
        if not m: raise ValueError("Porta ou intervalo invalido")
        low,high=int(m[1]),int(m[2] or m[1])
        if not 1<=low<=high<=65535: raise ValueError("Porta fora de 1-65535")
        out[k]=str(low) if low==high else f"{low}-{high}"
    if out["proto"] not in ("","tcp","udp"): raise ValueError("Protocolo invalido")
    if out["severity"] not in ("","high","review","observed"): raise ValueError("Nivel invalido")
    if out["iface"]:
        if not re.fullmatch(r"\d{1,10}",out["iface"]) or not 1<=int(out["iface"])<2**32:
            raise ValueError("ifIndex invalido")
    return out,begin,end

def query(f,begin,end):
    # JSON_TABLE expands only the saved rank and up to 20 tuples per origin.
    # Predicates for source and destination ports apply to the SAME tuple.
    clauses=["w.bucket_end>%s","w.bucket_end<=%s","w.state IN ('observed','incomplete')",
             "JSON_VALUE(w.detail,'$.engine')='raw_v1'","j.src_port IS NOT NULL"]
    params=[begin,end]
    for field,col in (("src","j.src_ip"),("dst","j.dst_ip"),("proto","j.protocol"),("severity","j.severity"),("iface","w.if_index")):
        if f[field]:
            clauses.append(col+"=%s");params.append(int(f[field]) if field=="iface" else f[field])
    for field,col in (("sport","j.src_port"),("dport","j.dst_port")):
        if f[field]:
            low,_,high=f[field].partition("-")
            clauses.append(col+" BETWEEN %s AND %s");params.extend((int(low),int(high or low)))
    sql="""SET STATEMENT max_statement_time=15 FOR
SELECT w.bucket_end,w.if_index,w.state,j.src_ip,j.protocol,j.severity,j.src_port,j.dst_ip,j.dst_port,
j.mbps,j.pps,j.first_utc,j.last_utc
FROM orby_cgnat_outbound_windows w
CROSS JOIN JSON_TABLE(w.detail,'$.rank[*]' COLUMNS(
 src_ip VARCHAR(45) PATH '$.src', protocol VARCHAR(20) PATH '$.protocol',
 severity VARCHAR(12) PATH '$.severity',
 NESTED PATH '$.port_evidence[*]' COLUMNS(
 src_port INT PATH '$.src_port',dst_ip VARCHAR(45) PATH '$.dst',
 dst_port INT PATH '$.dst_port',mbps DOUBLE PATH '$.mbps',pps DOUBLE PATH '$.pps',
 first_utc VARCHAR(40) PATH '$.first_utc',last_utc VARCHAR(40) PATH '$.last_utc')
)) j WHERE """+" AND ".join(clauses)+"""
ORDER BY w.bucket_end DESC,w.if_index,j.mbps DESC,j.src_ip,j.protocol,j.src_port,j.dst_ip,j.dst_port
LIMIT 501"""
    return sql,tuple(params)

def search(store,f,begin,end):
    sql,params=query(f,begin,end)
    rows=store._q(sql,params)
    return [dict(zip(FIELDS,r)) for r in rows[:MAX_ROWS]],len(rows)>MAX_ROWS

def csv_text(rows):
    out=io.StringIO(newline="")
    w=csv.DictWriter(out,fieldnames=FIELDS)
    w.writeheader()
    for row in rows:
        # All string fields come from validated telemetry or enums; prevent spreadsheet formulas.
        w.writerow({k:("'"+v if isinstance(v,str) and v.startswith(("=","+","-","@","\t","\r")) else v) for k,v in row.items()})
    return out.getvalue()
