"""Restricted, read-only NAT investigation. Exact tuple or bounded private-IP history."""
from datetime import datetime,timezone,timedelta
from ipaddress import ip_address
from ..customers import Radius,RadiusError,CustomerError
from .. import mikrotik_nat as nat
from ..mikrotik_probe import inside
from ..clickhouse import Client

def allowed_ids(env):
    vals=env.get("ORBYMON_NAT_ALLOWED_UIDS","").split(",")
    return {int(v) for v in vals if v.isascii() and v.isdigit() and int(v)>0}

def permitted(user,env):
    return bool(user and user.get("totp_enabled") and not user.get("disabled") and int(user["id"]) in allowed_ids(env))

def client(env):
    if not env.get("ORBYMON_NAT_CH_PASSWORD"): raise ValueError("Acesso NAT ainda não configurado.")
    return Client("http://127.0.0.1:8123","orbyflow_nat_reader",env["ORBYMON_NAT_CH_PASSWORD"],"orbyflow_nat",timeout=20)

def parse_time(v):
    try:
        dt=datetime.fromisoformat(v.replace("Z","+00:00"))
        if dt.tzinfo is None: raise ValueError()
        return dt.astimezone(timezone.utc)
    except (ValueError,AttributeError,OverflowError):
        raise ValueError("Informe data/hora ISO com fuso, por exemplo 2026-12-04T14:35:44.528-03:00.") from None

def ms(dt):
    return round(dt.timestamp()*1000)

def ipv4(v):
    a=ip_address(v)
    if a.version!=4: raise ValueError("Informe um IPv4 exato.")
    return str(a)

def port(v):
    try: n=int(v)
    except (ValueError,TypeError): raise ValueError("Porta inválida.") from None
    if not 1<=n<=65535: raise ValueError("Porta inválida.")
    return n

def private_history(c,ip,start,end,proto,remote=None,rport=None):
    if not inside(ip): raise ValueError("Informe um IPv4 privado ou CGNAT.")
    if not timedelta(0)<end-start<=timedelta(hours=1): raise ValueError("Intervalo máximo: 1 hora.")
    args=dict(ip=ip,start=ms(start),end=ms(end))
    where="private_ip={ip:String} AND last_ms>={start:UInt64} AND last_ms<{end:UInt64}"
    if proto:
        args["proto"]=proto;where+=" AND protocol={proto:UInt8}"
    if remote:
        args["remote"]=remote;where+=" AND remote_ip={remote:String}"
    if rport:
        args["rport"]=rport;where+=" AND remote_port={rport:UInt16}"
    rows=c.query("SELECT private_ip,private_port,public_ip,public_port,remote_ip,remote_port,protocol,first_ms,last_ms,exporter,export_sysid FROM "+nat.TABLE+" FINAL WHERE "+where+" AND file_id IN (SELECT file_id FROM "+nat.FILES+" FINAL) ORDER BY last_ms DESC LIMIT 101",args,settings={"max_execution_time":15,"max_threads":2,"max_memory_usage":512*1024**2,"use_skip_indexes_if_final":1})
    return dict(rows=rows[:100],limited=len(rows)>100,private_ips_in_returned_sample=sorted({r["private_ip"] for r in rows[:100]}))

def search(c,form,now=None):
    now=now or datetime.now(timezone.utc)
    mode=form.get("mode")
    ip=ipv4(form.get("ip",""))
    proto={"tcp":6,"udp":17,"both":None}.get(form.get("protocol"))
    if form.get("protocol") not in ("tcp","udp","both"): raise ValueError("Protocolo inválido.")
    remote=ipv4(form["remote"]) if form.get("remote") else None
    rp=port(form["remote_port"]) if form.get("remote_port") else None
    start=parse_time(form.get("start",""))
    if start<now-timedelta(days=2) or start>now+timedelta(minutes=5): raise ValueError("Consulta fora da retenção experimental de 2 dias.")
    if mode=="public":
        if not ip_address(ip).is_global or ip_address(ip).is_multicast or proto is None: raise ValueError("Informe IP público, porta e protocolo TCP ou UDP.")
        result=nat.lookup(c,ip,port(form.get("public_port")),proto,start.isoformat(),remote,rp)
    elif mode=="private":
        end=parse_time(form.get("end",""))
        if end>now+timedelta(minutes=5): raise ValueError("Fim no futuro.")
        result=private_history(c,ip,start,end,proto,remote,rp)
    else: raise ValueError("Tipo de pesquisa inválido.")
    for row in result["rows"]:
        for key in ("first","last"):
            row[key+"_utc"]=datetime.fromtimestamp(int(row[key+"_ms"])/1000,timezone.utc).isoformat(timespec="milliseconds")
    return result

def radius_candidates(result,form,radius_env):
    """Only one observed private IP, exact public tuple, explicit user action."""
    if form.get("mode")!="public":
        return dict(state="unsupported",message="Identificação PPPoE exige consulta por tupla pública e instante exato.",rows=[])
    ips=result["private_ips_in_returned_sample"]
    if result["limited"] or len(ips)!=1:
        return dict(state="ambiguous",message="Consulta NAT sem candidato único na amostra ou limitada; refine o destino antes de consultar o RADIUS.",rows=[])
    # Do not conflate private address spaces across exporters.
    exporters={(r["exporter"],r["export_sysid"]) for r in result["rows"]}
    if len(exporters)!=1:
        return dict(state="ambiguous",message="Mais de um exportador observado; não atribuir login sem validar domínio NAS.",rows=[])
    radius=None
    try:
        radius=Radius(radius_env)
        if not radius.enabled:
            return dict(state="not_configured",message="Configure a fonte histórica em Clientes > Identificação de assinante.",rows=[])
        when=parse_time(form["start"])
        found=radius.sessions_exact(ips[0],when)
        rows=[]
        for r in found["rows"]:
            row={k:r.get(k) for k in ("login","inicio","fim","nas","mac","cliente","contrato")}
            for k in ("inicio","fim"):
                if row[k] is not None: row[k]=row[k].replace(tzinfo=timezone.utc).isoformat(timespec="seconds")
            rows.append(row)
        state="no_candidate" if not rows else "ambiguous" if len(rows)>1 or found["source_limit_reached"] else "candidate"
        return dict(state=state,rows=rows,ip=ips[0],when=when.isoformat(),limited=found["source_limit_reached"],message="Candidatos históricos retornados pela fonte. IP consultado pode ser reutilizado; não há verificação independente de NAS, completude ou sessão aberta desatualizada.")
    except (RadiusError,CustomerError,ValueError,OSError):
        return dict(state="unavailable",message="Fonte histórica indisponível, não configurada corretamente ou com horários inválidos.",rows=[])
    finally:
        if radius is not None: radius.close()
