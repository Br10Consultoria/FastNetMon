"""Opt-in passive scan/audit notifications, independent of DDoS.
Only configured Telegram destinations; no mitigation. Per-chat delivery watermark.
"""
import argparse,hashlib,html,json,os,re
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from pathlib import Path
from .notify_telegram import Settings,Telegram,Formatter
from .admin.config_store import read_env

MAX_MESSAGES=5
LOOKBACK=60
FRESH=20

def flags(env):
    reminder=int(env.get("ORBYMON_NOTIFY_SCAN_REMINDER_MIN","60"))
    if not 30<=reminder<=1440: raise ValueError("Intervalo de avisos inválido")
    enabled=[]
    if env.get("ORBYMON_NOTIFY_SCAN_TCP")=="1": enabled.append(("tcp",("horizontal","vertical")))
    if env.get("ORBYMON_NOTIFY_SCAN_UDP")=="1": enabled.append(("udp",("horizontal","vertical")))
    if env.get("ORBYMON_NOTIFY_SCAN_AUDIT")=="1": enabled.append(("tcp",("smtp25","firewall")))
    return enabled,reminder

def digest(*parts):
    return hashlib.sha256(json.dumps(parts,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()

def message(fmt,proto,kind,ip,direction,target,rows):
    labels={"horizontal":"Possível scan horizontal","vertical":"Possível scan vertical","smtp25":"SMTP TCP/25 observado","firewall":"Auditoria de firewall"}
    nets=set()
    for row in rows:
        try:
            data=json.loads(row[5]) if isinstance(row[5],str) else row[5]
            nets.update(str(n)[:100] for n in data.get("networks",[]) if isinstance(n,str))
        except (ValueError,TypeError,AttributeError): pass
    first,last=rows[-1][0],rows[0][0]
    e=html.escape
    return "\n".join([fmt.header("⚠️",labels[kind]+" — observação passiva"),
        "Origem: <code>"+e(ip)+"</code> · "+("Recebido" if direction=="in" else "Originado"),
        "Protocolo: "+proto.upper()+" · "+("Destino: " if kind=="vertical" else "Porta: ")+e(target),
        "Rede monitorada: "+e("; ".join(sorted(nets)[:8]) or "Não informada"),
        "Últimas 60 min: %d janelas; %d registros amostrados; máximo de %d destinos e %d portas por janela."%(len(rows),sum(int(r[4]) for r in rows),max(int(r[2]) for r in rows),max(int(r[3]) for r in rows)),
        "Primeira/última janela UTC: "+str(first)+" / "+str(last),
        "Investigar no OrbyFlow. Não confirma ataque, conexão ou abuso. Nenhum bloqueio aplicado."])

def candidates(cur,enabled,now):
    groups=defaultdict(list)
    for proto,kinds in enabled:
        table="orby_scan_findings" if proto=="tcp" else "orby_udp_findings"
        cur.execute("SELECT bucket_end,direction,kind,src_ip,target_key FROM "+table+" WHERE bucket_end>%s AND bucket_end<=%s AND kind IN ("+",".join(["%s"]*len(kinds))+") GROUP BY bucket_end,direction,kind,src_ip,target_key ORDER BY bucket_end DESC LIMIT 5001",
                    (now-timedelta(minutes=FRESH),now,*kinds))
        raw=cur.fetchall()
        if len(raw)>5000: raise RuntimeError("Volume de candidatos excedeu o limite; consulte painel")
        for bucket,direction,kind,ip,target in raw:
            groups[(proto,kind,ip,direction,target)].append(bucket)
    return sorted(((max(v),k) for k,v in groups.items()),key=lambda x:(x[0],x[1]))

def due(state,bucket,now,reminder):
    return not state or (bucket>state[0] and now-state[1]>=timedelta(minutes=reminder))

def process(db,settings,enabled,reminder,now=None,dry_run=False,factory=Telegram):
    now=now or datetime.now(timezone.utc).replace(tzinfo=None,microsecond=0)
    fmt=Formatter(settings)
    sent=0
    failed=0
    try:
        with db.cursor() as cur:
            cur.execute("SELECT GET_LOCK('orbyflow_scan_notify_v1',0)")
            if cur.fetchone()[0]!=1: return 0
            try:
                groups=candidates(cur,enabled,now)
                print("Grupos recentes elegíveis:",len(groups),"simulação:",dry_run)
                for bucket,k in groups:
                    if sent+failed>=MAX_MESSAGES: break
                    proto,kind,ip,direction,target=k
                    case=digest(*k)
                    table="orby_scan_findings" if proto=="tcp" else "orby_udp_findings"
                    rows=None
                    for chat in dict.fromkeys(settings.chats):
                        if sent+failed>=MAX_MESSAGES: break
                        # Include bot identity without storing or printing token/chat IDs.
                        recipient=digest(settings.token.split(":")[0],chat)
                        cur.execute("SELECT last_bucket,sent_at FROM orby_scan_notify_state WHERE recipient_hash=%s AND case_hash=%s",(recipient,case))
                        if not due(cur.fetchone(),bucket,now,reminder): continue
                        if rows is None:
                            cur.execute("SELECT bucket_end,kind,destinations,ports,records,detail FROM "+table+" WHERE direction=%s AND kind=%s AND src_ip=%s AND target_key=%s AND bucket_end>%s AND bucket_end<=%s ORDER BY bucket_end DESC LIMIT 6",(direction,kind,ip,target,now-timedelta(minutes=LOOKBACK),now))
                            rows=cur.fetchall()
                        if not rows: continue
                        if dry_run:
                            sent+=1
                            continue
                        try:
                            factory(settings.token,[chat]).send(message(fmt,*k,rows))
                        except Exception:
                            failed+=1
                            print("Falha no envio de aviso de scan; nova tentativa enquanto evento recente.")
                            continue
                        cur.execute("INSERT INTO orby_scan_notify_state(recipient_hash,case_hash,last_bucket,sent_at) VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE last_bucket=VALUES(last_bucket),sent_at=VALUES(sent_at)",(recipient,case,bucket,now))
                        db.commit();sent+=1
                if not dry_run:
                    cur.execute("DELETE FROM orby_scan_notify_state WHERE sent_at<%s",(now-timedelta(days=30),))
                    db.commit()
            finally:
                cur.execute("SELECT RELEASE_LOCK('orbyflow_scan_notify_v1')");cur.fetchone()
        print("Avisos candidatos" if dry_run else "Avisos entregues",sent,"falhas",failed)
        if failed: raise RuntimeError("Uma ou mais entregas Telegram falharam")
        return sent
    except Exception:
        db.rollback()
        raise

def main():
    p=argparse.ArgumentParser();p.add_argument("--env-file",default="/etc/orbymon/telegram.env");p.add_argument("--dry-run",action="store_true")
    a=p.parse_args()
    try:
        env=read_env(Path(a.env_file))
        enabled,reminder=flags(env)
        if not enabled:
            print("Avisos passivos desativados; configure no painel Telegram.")
            return 0
        s=Settings.from_env(env)
        from .mysql_sink import connection_from_env
        db=connection_from_env()
        try: process(db,s,enabled,reminder,dry_run=a.dry_run)
        finally: db.close()
        return 0
    except Exception as exc:
        # No token, chat IDs, or API response in service log.
        print("Falha no notificador passivo:",type(exc).__name__)
        return 1
if __name__=="__main__": raise SystemExit(main())
