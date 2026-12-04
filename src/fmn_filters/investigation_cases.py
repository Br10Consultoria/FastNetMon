"""Human review of passive findings. No suppression, mitigation or notifications."""
from ipaddress import ip_address,ip_network
import json
from .scan_watch import KINDS
STATES={"review":"Em investigação","sent":"Encaminhado ao responsável","legitimate":"Atividade legítima informada","confirmed":"Abuso confirmado pelo responsável","inconclusive":"Inconclusivo"}
def key(form):
    ip=str(ip_address(form.get("ip","")))
    direction=form.get("direction","")
    kind=form.get("kind","")
    target=form.get("target","")
    if direction not in ("in","out") or kind not in KINDS: raise ValueError("Ocorrência inválida")
    if kind=="vertical": target=str(ip_address(target))
    elif not target.isascii() or not target.isdigit() or not 1<=int(target)<=65535: raise ValueError("Porta inválida")
    else: target=str(int(target))
    return ip,direction,kind,target

def note(form):
    state=form.get("status","")
    msg=form.get("note","").strip()
    if state not in STATES or not 5<=len(msg)<=2000: raise ValueError("Informe situação e justificativa (5 a 2000 caracteres)")
    return state,msg

def tables(protocol):
    if protocol=="tcp": return "orby_scan_findings","orby_investigation_notes"
    if protocol=="udp": return "orby_udp_findings","orby_udp_investigation_notes"
    raise ValueError("Protocolo inválido")

def list_cases(q,hours,protocol="tcp"):
    findings,notes=tables(protocol)
    if hours not in (1,6,24): raise ValueError("Período inválido")
    sql=("SELECT f.src_ip,f.direction,f.kind,f.target_key,COUNT(*),MIN(f.bucket_end),MAX(f.bucket_end),SUM(f.records),MAX(f.destinations),"
         "(SELECT n.status FROM orby_investigation_notes n WHERE n.src_ip=f.src_ip AND n.direction=f.direction AND n.kind=f.kind AND n.target_key=f.target_key ORDER BY n.id DESC LIMIT 1), "
         "(SELECT n.created_at FROM orby_investigation_notes n WHERE n.src_ip=f.src_ip AND n.direction=f.direction AND n.kind=f.kind AND n.target_key=f.target_key ORDER BY n.id DESC LIMIT 1) "
         "FROM orby_scan_findings f WHERE f.bucket_end>=UTC_TIMESTAMP()-INTERVAL %s HOUR GROUP BY f.src_ip,f.direction,f.kind,f.target_key ORDER BY MAX(f.bucket_end) DESC LIMIT 201")
    sql=sql.replace("orby_scan_findings",findings).replace("orby_investigation_notes",notes)
    rows=q(sql,(hours,))
    return [(*r[:-2], (r[-2] + ":new" if r[-2] and r[-1] and r[6]>r[-1] else r[-2])) for r in rows[:200]],len(rows)>200

def detail(q,k,protocol="tcp"):
    findings,notes_table=tables(protocol)
    w="src_ip=%s AND direction=%s AND kind=%s AND target_key=%s"
    raw=q("SELECT bucket_end,destinations,ports,records,detail FROM "+findings+" WHERE "+w+" AND bucket_end>=UTC_TIMESTAMP()-INTERVAL 30 DAY ORDER BY bucket_end DESC LIMIT 201",k)
    notes=q("SELECT created_at,status,note,actor FROM "+notes_table+" WHERE "+w+" ORDER BY id DESC LIMIT 100",k)
    events=[]
    for t,d,p,r,detail in raw[:200]:
        data=json.loads(detail) if isinstance(detail,str) else detail
        events.append((t,d,p,r,data))
    # Exact IP and containing listed prefix, current active local reputation data only.
    addr=ip_address(k[0])
    found=[];rep_error=False
    try:
        rows=q("SELECT entry,source_label,category,first_seen,last_seen FROM orby_reputation_listings WHERE removed_at IS NULL LIMIT 10001",())
        if len(rows)>10000: rep_error=True
        else:
            for row in rows:
                try:
                    n=ip_network(row[0],strict=False)
                    if n.version==addr.version and addr in n: found.append(row)
                except ValueError: continue
    except Exception: rep_error=True
    return dict(events=events,notes=notes,reputation=found,rep_error=rep_error,truncated=len(raw)>200)

def add_note(q,k,state,msg,actor,protocol="tcp"):
    findings,notes=tables(protocol)
    if protocol=="udp" and k[2] not in ("horizontal","vertical"): raise ValueError("Tipo UDP inválido")
    if not q("SELECT 1 FROM "+findings+" WHERE src_ip=%s AND direction=%s AND kind=%s AND target_key=%s LIMIT 1",k):
        raise ValueError("Ocorrência não encontrada na retenção")
    q("INSERT INTO "+notes+"(src_ip,direction,kind,target_key,status,note,actor,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP())",k+(state,msg,actor),fetch=False)
