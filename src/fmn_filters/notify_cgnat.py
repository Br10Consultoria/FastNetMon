"""Opt-in, high-signal CGNAT notifications; independent of collection/import."""
import argparse,html,json
from datetime import datetime,timedelta,timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from .admin.config_store import read_env
from .notify_telegram import Settings,Telegram
from .notify_scans import digest,due

MAX_MESSAGES=5
REMINDER=30
FRESH=12

def candidates(cur,now):
    cur.execute("""SET STATEMENT max_statement_time=5 FOR SELECT bucket_end,if_index,detail
FROM orby_cgnat_outbound_windows WHERE bucket_end>%s AND bucket_end<=%s
ORDER BY bucket_end DESC,if_index LIMIT 48""",(now-timedelta(minutes=FRESH),now))
    seen=set();output=[]
    for bucket,index,detail in cur.fetchall():
        r=json.loads(detail)
        if r.get("engine")!="raw_v1" or index in seen: continue
        seen.add(index)
        if r.get("state")!="observed": continue
        for f in r.get("rank",[]):
            if f.get("severity")=="high": output.append((bucket,index,f))
    return sorted(output,key=lambda x:(-x[2]["peak"]["mbps"],-x[2]["peak_pps"]["pps"],x[1],x[2]["src"]))

def message(settings,bucket,index,f):
    e=lambda x:html.escape(str(x))
    t=bucket.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(settings.tz))
    lines=["⚠️ <b>OrbyFlow — tráfego de saída anormal</b>",
           e(settings.site) if settings.site else "",
           "Janela até "+e(t.strftime("%d/%m/%Y %H:%M %Z"))+" · ifIndex "+str(index),
           "Origem pública: <code>"+e(f["src"])+"</code> · "+e(f["protocol"].upper()),
           e(f["category"])+" · "+e("; ".join(f["signals"])),
           "Pico publico estimado: "+e(f["peak"]["mbps"])+" Mb/s · "+e(f["peak_pps"]["pps"])+" PPS"]
    if f.get("classification")=="private_candidate":
        lines.append("Sinal privado calculado pelo NETMAP; detalhes e portas somente no painel autorizado. Os picos acima sao agregados publicos.")
        lines.append("Candidato passivo, não confirma ataque ou assinante. Nenhum bloqueio aplicado.")
        return "\n".join(x for x in lines if x)
    if f.get("classification")=="shared_aggregate_candidate":
        lines.append("Pressao agregada no IP compartilhado; nenhuma origem privada individual acima dos criterios de alta prioridade.")
    lines.append("Principais tuplas observadas (porta origem → destino:porta):")
    for x in f.get("port_evidence",[])[:5]:
        lines.append("<code>"+e(x["src_port"])+" → "+e(x["dst"])+":"+e(x["dst_port"])+"</code> · "+e(x["mbps"])+" Mb/s médios")
    if not f.get("port_evidence"): lines.append("Porta de origem indisponível; consulte painel.")
    lines.append("Candidato passivo, não confirma ataque ou assinante. Nenhum bloqueio aplicado.")
    return "\n".join(x for x in lines if x)

def process(db,settings,now=None,dry_run=False,factory=Telegram):
    now=now or datetime.now(timezone.utc).replace(tzinfo=None,microsecond=0)
    sent=failed=0
    try:
        with db.cursor() as cur:
            cur.execute("SELECT GET_LOCK('orbyflow_cgnat_notify_v1',0)")
            if cur.fetchone()[0]!=1: return 0
            try:
                for bucket,index,f in candidates(cur,now):
                    case=digest("cgnat-live-v1",index,f["src"],f["protocol"])
                    for chat in dict.fromkeys(settings.chats):
                        if sent+failed>=MAX_MESSAGES: break
                        recipient=digest(settings.token.split(":")[0],chat)
                        cur.execute("SELECT last_bucket,sent_at FROM orby_scan_notify_state WHERE recipient_hash=%s AND case_hash=%s",(recipient,case))
                        if not due(cur.fetchone(),bucket,now,REMINDER): continue
                        if dry_run:
                            sent+=1;continue
                        try:
                            factory(settings.token,[chat]).send(message(settings,bucket,index,f))
                        except Exception:
                            failed+=1;print("Falha Telegram CGNAT (nova tentativa se recente)",flush=True);continue
                        cur.execute("INSERT INTO orby_scan_notify_state(recipient_hash,case_hash,last_bucket,sent_at) VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE last_bucket=VALUES(last_bucket),sent_at=VALUES(sent_at)",(recipient,case,bucket,now))
                        db.commit();sent+=1
                    if sent+failed>=MAX_MESSAGES: break
            finally:
                cur.execute("SELECT RELEASE_LOCK('orbyflow_cgnat_notify_v1')");cur.fetchone()
        print("CGNAT Telegram", "simulacao" if dry_run else "enviados",sent,"falhas",failed,flush=True)
        if failed: raise RuntimeError("entrega parcial")
        return sent
    except Exception:
        db.rollback();raise

def main():
    p=argparse.ArgumentParser();p.add_argument("--dry-run",action="store_true")
    p.add_argument("--env-file",default="/etc/orbymon/telegram.env")
    a=p.parse_args()
    try:
        env=read_env(Path(a.env_file))
        settings=Settings.from_env(env)
        from .mysql_sink import connection_from_env
        db=connection_from_env(read_timeout=15,write_timeout=15)
        try:
            process(db,settings,dry_run=a.dry_run)
            if env.get("ORBYMON_NOTIFY_PORT_DIVERSITY")=="1":
                from .notify_cgnat_ports import process as notify_ports
                pct=int(env.get("ORBYMON_PORT_DIVERSITY_PCT","80"))
                amount=int(env.get("ORBYMON_PORT_DIVERSITY_MIN_PORTS","300"))
                notify_ports(db,settings,threshold_pct=pct,min_ports=amount,
                             dry_run=a.dry_run)
        finally: db.close()
        return 0
    except Exception as exc:
        print("CGNAT Telegram indisponivel:",type(exc).__name__,flush=True);return 1
if __name__=="__main__": raise SystemExit(main())
