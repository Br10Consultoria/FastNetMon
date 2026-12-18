"""Passive high source-port diversity alerts. NOT active NAT-session exhaustion.

Samples are NETMAP-attributed five-minute Huawei NetStream observations.
Off by default; no network actions or packet capture.
"""
import html
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from .notify_scans import digest
from .notify_telegram import Telegram

MAX_MESSAGES = 5
FRESH_MINUTES = 12
REMINDER_MINUTES = 60


def candidates(cur, now, threshold_pct=80, min_ports=300):
    if not 70 <= int(threshold_pct) <= 100 or not 100 <= int(min_ports) <= 10000:
        raise ValueError("Limiar de diversidade de portas invalido")
    cur.execute("""SET STATEMENT max_statement_time=5 FOR SELECT
private_ip,public_ip,protocol,distinct_ports,allocated_ports,observed_pct,
flow_records,bucket_end
FROM orby_cgnat_port_activity_view
WHERE bucket_end=(SELECT MAX(bucket_end) FROM orby_cgnat_port_activity_view
                  WHERE bucket_end > %s AND bucket_end <= %s)
AND observed_pct >= %s AND distinct_ports >= %s
ORDER BY observed_pct DESC,distinct_ports DESC LIMIT 201""",
        (now-timedelta(minutes=FRESH_MINUTES),now,int(threshold_pct),int(min_ports)))
    records=cur.fetchall()
    if len(records)>200:
        raise RuntimeError("Avisos de diversidade: mais de 200 candidatos; investigar no Grafana")
    return records


def message(settings, item):
    private,public,proto,distinct,capacity,percent,records,at=item
    esc=lambda value: html.escape(str(value), quote=False)
    when=at.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(settings.tz))
    return "\n".join((
        "⚠️ <b>OrbyFlow — diversidade elevada de portas observadas</b>",
        esc(settings.site) if settings.site else "",
        "IP privado candidato: <code>"+esc(private)+"</code>",
        "IP público: <code>"+esc(public)+"</code> · "+esc(proto.upper()),
        "Portas públicas distintas vistas: "+esc(distinct)+" de "+esc(capacity),
        "Diversidade na faixa NETMAP: "+esc(percent)+"%",
        "Registros NetStream amostrados: "+esc(records),
        "Janela encerrada: "+esc(when.strftime("%d/%m/%Y %H:%M %Z")),
        "Atenção: isso NÃO mede traduções NAT simultaneamente ativas nem "
        "confirma esgotamento de portas. Pode refletir rotatividade de conexões. "
        "Confirme sessões no equipamento CGNAT antes de agir. Nenhum bloqueio."
    ))


def process(db,settings,now=None,threshold_pct=80,min_ports=300,
            dry_run=False,factory=Telegram):
    now=now or datetime.now(timezone.utc).replace(tzinfo=None,microsecond=0)
    if now.tzinfo:
        now=now.astimezone(timezone.utc).replace(tzinfo=None)
    sent=failed=0
    with db.cursor() as cur:
        cur.execute("SELECT GET_LOCK('orbyflow_cgnat_port_notify_v1',0)")
        lock=cur.fetchone()
        if not lock or lock[0]!=1:
            return 0
        try:
            for item in candidates(cur,now,threshold_pct,min_ports):
                priv,pub,proto,_,_,_,_,bucket=item
                case=digest("port-diversity-v1",priv,pub,proto)
                for chat in dict.fromkeys(settings.chats):
                    if sent+failed>=MAX_MESSAGES:
                        break
                    recipient=digest(settings.token.split(":")[0],chat)
                    cur.execute("""SELECT last_bucket,sent_at
FROM orby_cgnat_port_notify_state WHERE recipient_hash=%s AND case_hash=%s""",
                                (recipient,case))
                    old=cur.fetchone()
                    if old and not (bucket>old[0] and
                                   now-old[1]>=timedelta(minutes=REMINDER_MINUTES)):
                        continue
                    if dry_run:
                        sent+=1
                        continue
                    try:
                        factory(settings.token,[chat]).send(message(settings,item))
                    except Exception as exc:
                        failed+=1
                        print("Telegram portas observadas: falha "+type(exc).__name__,flush=True)
                        continue
                    cur.execute("""INSERT INTO orby_cgnat_port_notify_state
(recipient_hash,case_hash,last_bucket,sent_at)
VALUES (%s,%s,%s,%s)
ON DUPLICATE KEY UPDATE last_bucket=VALUES(last_bucket),sent_at=VALUES(sent_at)""",
                                (recipient,case,bucket,now))
                    db.commit()
                    sent+=1
                if sent+failed>=MAX_MESSAGES:
                    break
        finally:
            cur.execute("SELECT RELEASE_LOCK('orbyflow_cgnat_port_notify_v1')")
            cur.fetchone()
    print("CGNAT portas observadas Telegram: %s=%d falhas=%d"%
          ("simulados" if dry_run else "enviados",sent,failed),flush=True)
    if failed:
        raise RuntimeError("Entrega parcial de avisos de diversidade")
    return sent
