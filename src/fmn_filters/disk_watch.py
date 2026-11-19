"""Alerta de disco do OrbyFlow independente do MariaDB.

Executado em timer systemd como usuario orbymon. Estado em /run (tmpfs),
para continuar enviando Telegram mesmo quando a particao / fica cheia.
Nao altera log, arquivo NetFlow nem banco.
"""
from __future__ import annotations

import argparse
import html
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

from .health import CRIT, OK, WARN, RANK, check_disks

STATE_PATH = Path("/run/orbymon-disk-watch/state.json")
TELEGRAM_ENV = Path("/etc/orbymon/telegram.env")
REMIND_AFTER_SECONDS = 2 * 3600


def worst_disk(items):
    disks = [x for x in items if x["key"].startswith("disk:")]
    if not disks:
        raise RuntimeError("nenhum filesystem acessivel; nao e seguro reportar normal")
    return max(disks, key=lambda x: (RANK[x["status"]], x["value"])), disks


def advance(prev, level, now):
    """(estado, proxima notificacao). A confirmacao e feita SO apos envio bem sucedido."""
    last = prev.get("level", OK)
    runs = int(prev.get("runs", 0)) + 1 if last == level else 1
    result = {"level": level, "runs": runs,
              "notified": prev.get("notified", OK),
              "notified_at": float(prev.get("notified_at") or 0)}
    action = None
    if level == CRIT and runs >= 1:
        if result["notified"] != CRIT:
            action = "problem"
        elif now - result["notified_at"] >= REMIND_AFTER_SECONDS:
            action = "reminder"
    elif level == WARN and runs >= 2:
        if result["notified"] != WARN:
            action = "problem"
    elif level == OK and runs >= 2 and result["notified"] != OK:
        action = "recovered"
    return result, action


def read_state(path=STATE_PATH):
    try:
        if path.is_symlink():
            raise ValueError("state file is symlink")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("level") not in (OK, WARN, CRIT):
            raise ValueError("nivel invalido")
        return data
    except FileNotFoundError:
        return {"level": OK, "runs": 0, "notified": OK, "notified_at": 0}
    except (ValueError, json.JSONDecodeError):
        raise RuntimeError("estado do monitor de disco invalido, confira " + str(path))


def write_state(data, path=STATE_PATH):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise RuntimeError("arquivo de estado simbolico recusado")
    fd, temp = tempfile.mkstemp(prefix=".disk-watch-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.write("\n")
            f.flush()
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def sender(path=TELEGRAM_ENV):
    from .admin.config_store import read_env
    from .notify_telegram import Settings, Telegram
    from .channels import wrap
    env = read_env(path) if path.is_file() else {}
    if not env.get("TELEGRAM_BOT_TOKEN") or not env.get("TELEGRAM_CHAT_IDS"):
        return None, env.get("ORBYMON_SITE_NAME", "").strip()
    settings = Settings.from_env(env)
    return wrap(Telegram(settings.token, settings.chats),
                os.environ.get("ORBYMON_NOTIFY_ENV", "/etc/orbymon/notify.env"),
                settings.site), settings.site


def make_message(action, worst, disks, site=""):
    escape = html.escape
    host = escape(socket.gethostname())
    prefix = "[%s] " % escape(site) if site else ""
    if action == "recovered":
        head = "🟢 %s<b>Disco do OrbyFlow normalizado</b>" % prefix
    elif action == "reminder":
        head = "🔴 %s<b>DISCO CRITICO — problema continua</b>" % prefix
    elif worst["status"] == CRIT:
        head = "🔴 %s<b>DISCO CRITICO — risco de parada</b>" % prefix
    else:
        head = "🟠 %s<b>ATENCAO: espaco em disco baixo</b>" % prefix
    entries = [escape(x["label"] + ": " + x["value"]) for x in disks if x["status"] != OK]
    if not entries:
        entries = [escape(worst["label"] + ": " + worst["value"])]
    return "\n".join([head, "Servidor: <code>%s</code>" % host, *entries,
                      "Investigue logs e crescimento do MariaDB; nao apague os arquivos de banco."])


def safe_error_reason(exc):
    """Diagnostico util sem imprimir token, URL autenticada ou credenciais."""
    msg = str(exc).lower()
    if "sem acesso a api.telegram.org" in msg:
        return "sem acesso a api.telegram.org (DNS, firewall ou conectividade)"
    if "telegram recusou:" in msg:
        if "chat not found" in msg:
            return "Telegram: chat ID nao encontrado"
        if "bot was blocked" in msg:
            return "Telegram: o bot foi bloqueado no chat"
        if "unauthorized" in msg or "401" in msg:
            return "Telegram: token do bot invalido"
        if "forbidden" in msg or "403" in msg:
            return "Telegram: bot sem permissao para enviar ao chat"
        if "too many requests" in msg or "429" in msg:
            return "Telegram: limite temporario de requisicoes"
        return "Telegram recusou a mensagem; confira token, chat e permissoes"
    if isinstance(exc, PermissionError):
        return "permissao negada para ler configuracao ou gravar estado em /run"
    return type(exc).__name__


def main(argv=None):
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="apenas exibir estado, sem notificacao")
    mode.add_argument("--test", action="store_true", help="enviar Telegram de teste")
    ap.add_argument("--state", default=str(STATE_PATH))
    args = ap.parse_args(argv)

    try:
        worst, disks = worst_disk(check_disks())
        for it in disks:
            print("%s %s: %s" % (it["status"].upper(), it["label"], it["value"]))
        if args.check:
            return 0

        notify, site = sender()
        if args.test:
            if notify is None:
                print("ERRO: configure TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_IDS no painel Telegram", file=sys.stderr)
                return 2
            notify.send("✅ <b>Teste do monitor de disco OrbyFlow</b>\nServidor: <code>%s</code>\n%s" %
                        (html.escape(socket.gethostname()), html.escape(worst["value"])))
            print("Telegram: teste enviado")
            return 0

        state_path = Path(args.state)
        prior = read_state(state_path)
        state, action = advance(prior, worst["status"], time.time())
        if action and notify is not None:
            notify.send(make_message(action, worst, disks, site))
            state["notified"], state["notified_at"] = worst["status"], time.time()
            print("Telegram: %s enviado" % action)
        elif action:
            print("Telegram nao configurado: alerta de disco aguardando token/chat")
        write_state(state, state_path)
        return 0
    except Exception as exc:
        # Nao expor token, URLs de webhook nem credenciais em journals.
        print("DISK-WATCH FALHA: %s" % safe_error_reason(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
