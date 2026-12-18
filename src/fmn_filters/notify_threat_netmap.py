"""Opt-in Telegram for verified C2 indicators with passive NETMAP candidate attribution.

Never blocks traffic. Per-recipient and per-private/destination dedupe.
Reads only the restricted threat view, not the NETMAP snapshot.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
import argparse
import html
import os

from .admin.config_store import read_env
from .notify_scans import digest
from .notify_telegram import Settings, Telegram

MAX_MESSAGES = 5
MAX_ROWS = 1000
MAX_DESTINATIONS = 6
FRESH_MIN = 20
REMINDER_MIN = 60


def candidates(cur, now):
    """Contatos recentes com C2 por IP privado, ordenados por ultima evidência."""
    cur.execute("""SET STATEMENT max_statement_time=5 FOR
SELECT private_ip,public_ip,public_port,remote_ip,remote_port,protocol,
       sources,malware,last_seen
FROM orby_threat_netmap_view
WHERE category='bot' AND last_seen >= %s AND last_seen <= %s
ORDER BY last_seen DESC LIMIT 1001""", (now - timedelta(minutes=FRESH_MIN), now))
    rows = cur.fetchall()
    if len(rows) > MAX_ROWS:
        raise RuntimeError("C2 NETMAP: mais de 1000 evidencias recentes; consulte o painel")
    return rows


def group_contacts(rows):
    """Um alerta por IP privado candidato; destinos e famílias consolidados."""
    grouped = {}
    for row in rows:
        private = row[0]
        if private not in grouped:
            grouped[private] = {"private": private, "latest": row[8],
                                "contacts": [], "destinations": set(),
                                "families": set(), "events": 0}
        group = grouped[private]
        group["latest"] = max(group["latest"], row[8])
        group["events"] += 1
        if row[7]:
            group["families"].update(f.strip() for f in row[7].split(",") if f.strip())
        key = (row[3], row[4], row[5], row[7])
        if key not in group["destinations"] and len(group["contacts"]) < MAX_DESTINATIONS:
            group["contacts"].append(row)
        group["destinations"].add(key)
    return sorted(grouped.values(), key=lambda item: item["latest"], reverse=True)


def message(settings, group):
    e = lambda x: html.escape(str(x), quote=False)
    stamp = group["latest"].replace(tzinfo=timezone.utc).astimezone(ZoneInfo(settings.tz))
    lines = ["🛡️ <b>OrbyFlow SOC — contatos suspeitos com C2</b>"]
    if settings.site:
        lines.append(e(settings.site))
    lines.extend((
        "IP privado candidato: <code>" + e(group["private"]) + "</code>",
        "Famílias: " + e(", ".join(sorted(group["families"]))[:180] or "não identificadas"),
        "Destinos distintos: " + str(len(group["destinations"])) +
            " · evidências na janela: " + str(group["events"]),
        "Último contato: " + e(stamp.strftime("%d/%m/%Y %H:%M %Z")),
        "<b>Exemplos (porta pública → destino):</b>"
    ))
    for row in group["contacts"]:
        private, public, sport, remote, dport, proto, sources, family, last = row
        lines.append("<code>" + e(public) + ":" + e(sport) + " → " +
                     e(remote) + ":" + e(dport) + "</code> · " +
                     e(str(proto).upper()) + (" · " + e(family) if family else ""))
    if len(group["destinations"]) > len(group["contacts"]):
        lines.append("Mais " + str(len(group["destinations"]) - len(group["contacts"])) +
                     " destinos/combinações no painel.")
    lines.append("Contato observado com infraestrutura listada, não comprova infecção. "
                 "IP privado é candidato NETMAP, não identifica contrato. "
                 "Nenhum bloqueio aplicado.")
    return "\n".join(lines)


def process(db, settings, now=None, dry_run=False, factory=Telegram):
    now = now or datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    if now.tzinfo:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    sent = failed = 0
    with db.cursor() as cur:
        cur.execute("SELECT GET_LOCK('orbyflow_threat_netmap_notify_v1',0)")
        locked = cur.fetchone()
        if not locked or locked[0] != 1:
            return 0
        try:
            for group in group_contacts(candidates(cur, now)):
                # v2: uma identidade por IP privado, não por destino; o novo case
                # não modifica os estados v1 gravados anteriormente.
                case_hash = digest("c2-netmap-v2", group["private"])
                bucket = group["latest"]
                for chat in dict.fromkeys(settings.chats):
                    if sent + failed >= MAX_MESSAGES:
                        break
                    recipient = digest(settings.token.split(":")[0], chat)
                    cur.execute("SELECT last_bucket,sent_at FROM orby_threat_c2_notify_state "
                                "WHERE recipient_hash=%s AND case_hash=%s", (recipient, case_hash))
                    old = cur.fetchone()
                    if old and not (bucket > old[0] and
                                   now - old[1] >= timedelta(minutes=REMINDER_MIN)):
                        continue
                    if dry_run:
                        sent += 1
                        continue
                    try:
                        factory(settings.token, [chat]).send(message(settings, group))
                    except Exception as exc:
                        failed += 1
                        print("Telegram C2: erro de envio " + type(exc).__name__, flush=True)
                        continue
                    cur.execute("INSERT INTO orby_threat_c2_notify_state "
                                "(recipient_hash,case_hash,last_bucket,sent_at) VALUES (%s,%s,%s,%s) "
                                "ON DUPLICATE KEY UPDATE last_bucket=VALUES(last_bucket),sent_at=VALUES(sent_at)",
                                (recipient,case_hash,bucket,now))
                    db.commit()
                    sent += 1
                if sent + failed >= MAX_MESSAGES:
                    break
        finally:
            cur.execute("SELECT RELEASE_LOCK('orbyflow_threat_netmap_notify_v1')")
            cur.fetchone()
    print("Telegram C2 NETMAP: %s=%d falhas=%d" %
          ("simulados" if dry_run else "enviados", sent, failed), flush=True)
    if failed:
        raise RuntimeError("Telegram C2: entrega parcial")
    return sent


DB_ENV_KEYS = ("ORBYMON_DB_HOST", "ORBYMON_DB_NAME", "ORBYMON_DB_USER",
               "ORBYMON_DB_PASSWORD", "ORBYMON_DB_PORT",
               "ORBYMON_DB_CONNECT_TIMEOUT", "ORBYMON_DB_READ_TIMEOUT",
               "ORBYMON_DB_WRITE_TIMEOUT")


def load_db_env(path, env=None):
    """CLI avulsa: carrega as credenciais ausentes sem executar pipeline.env.

    Systemd ja fornece as variaveis; jamais sobrescrever sua configuracao.
    """
    env = os.environ if env is None else env
    required = DB_ENV_KEYS[:4]
    if all(env.get(key) for key in required):
        return
    source = read_env(Path(path))
    for key in DB_ENV_KEYS:
        if not env.get(key) and source.get(key):
            env[key] = source[key]
    missing = [key for key in required if not env.get(key)]
    if missing:
        raise ValueError("Variáveis ausentes de pipeline.env: " + ", ".join(missing))


def main(argv=None):
    p = argparse.ArgumentParser(description="Avisos passivos C2/NETMAP com deduplicação")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--env-file", default="/etc/orbymon/telegram.env")
    p.add_argument("--db-env-file", default="/etc/orbymon/pipeline.env")
    a = p.parse_args(argv)
    try:
        env = read_env(Path(a.env_file))
        if env.get("ORBYMON_NOTIFY_C2_NETMAP") != "1":
            print("Telegram C2 NETMAP desativado: habilite no painel Telegram", flush=True)
            return 0
        settings = Settings.from_env(env)
        # Uma execucao manual nao herda EnvironmentFile do systemd.
        load_db_env(a.db_env_file)
        from .mysql_sink import connection_from_env
        db = connection_from_env(read_timeout=15, write_timeout=15)
        try:
            process(db, settings, dry_run=a.dry_run)
        finally:
            db.close()
        return 0
    except Exception as exc:
        print("Telegram C2 NETMAP indisponível: " + type(exc).__name__, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
