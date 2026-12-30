"""Painel web de administracao do OrbyFlow (Flask). Execucao: gunicorn com TLS (ver setup-admin.sh)."""
from __future__ import annotations

import copy
from datetime import timedelta
import functools
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for

from . import security, nat_view
from .config_store import ConfigStore, Paths, parse_cidrs, parse_ints, parse_ips
from .db import Store

IDLE_SECONDS = 30 * 60
MAX_FAILS_USER, MAX_FAILS_IP = 5, 20
USERNAME = re.compile(r"^[a-z0-9_.-]{3,40}$")
SCOPES = ("dedicated", "cgnat_pool", "cgnat_private", "cgnat_subscriber")
SCOPE_PT = {"dedicated": "IP dedicado", "cgnat_pool": "Pool CGNAT", "cgnat_private": "Assinante (pré-NAT)",
            "cgnat_subscriber": "Assinante (via log A10)"}
METRICS = (("min_pps", "Pacotes/s", float), ("min_mbps", "Mbps", float), ("min_remote_ips", "IPs remotos", int),
           ("min_syn_ratio", "Fração SYN", float), ("min_zero_port_ratio", "Fração porta 0", float))
SERVICES = ("orbymon-nfcapd@huawei.service", "orbymon-a10-nat.service", "orbymon-flow-rollup-huawei.timer",
            "orbymon-bidir-huawei.timer", "orbymon-ip-huawei.timer", "orbymon-telegram.timer",
            "orbymon-scan-watch.timer", "orbymon-udp-watch.timer", "orbymon-scan-notify.timer",
            "orbymon-threat-intel.timer", "orbymon-behavior-watch.timer", "orbymon-behavior-long.timer",
            "orbymon-retention.timer", "orbymon-calibrate.timer", "orbymon-filter-rules.timer",
            "orbymon-exceptions.timer", "orbymon-health.timer", "orbymon-backup.timer", "orbymon-mitigation.timer",
            "orbymon-gobgpd.service", "grafana-server.service", "mariadb.service", "clickhouse-server.service")


def _secret_key(env):
    path = env.get("ORBYMON_ADMIN_SECRET_FILE")
    if path and Path(path).exists():
        return Path(path).read_bytes()
    if env.get("ORBYMON_ADMIN_TESTING") == "1":
        return b"test-secret-key-only-for-tests-0123456789"
    raise RuntimeError("defina ORBYMON_ADMIN_SECRET_FILE (gerado pelo setup-admin.sh)")


def create_app(store: Store | None = None, config: ConfigStore | None = None, env=os.environ, telegram_factory=None):
    app = Flask(__name__)
    testing = env.get("ORBYMON_ADMIN_TESTING") == "1"
    app.config.update(SECRET_KEY=_secret_key(env), SESSION_COOKIE_SECURE=not testing, SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_NAME="orbymon_admin",
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=256 * 1024)
    store = store or Store()
    config = config or ConfigStore(Paths(env))
    from ..partner_cgnat_evidence import evidence_link
    app.jinja_env.globals.update(SCOPE_PT=SCOPE_PT, METRICS=METRICS, SCOPES=SCOPES,
                                 public_evidence_link=evidence_link)

    def sampling_label(cfg):
        # Referência administrativa por fonte. Não multiplica valores do nfdump.
        source = str(cfg.get("source", "")).upper()
        value = str(env.get("ORBYMON_SAMPLING_" + source, ""))
        if re.fullmatch(r"[1-9][0-9]{0,8}", value):
            return "Amostragem de referência " + source + " 1:" + value + " (declarada, sem validação por fluxo)"
        return "Fator de amostragem não informado para esta fonte"

    def client_ip():
        return request.remote_addr or "?"

    def audit(action, detail=""):
        store.audit(g.user["username"] if g.get("user") else "-", client_ip(), action, detail)

    # ---------------------------------------------------------------- protecoes globais
    @app.before_request
    def guard():
        session.permanent = True
        if "csrf" not in session:
            session["csrf"] = security.new_csrf_token()
        if request.method == "POST" and not security.same_token(request.form.get("csrf"), session.get("csrf")):
            abort(400, "token CSRF invalido: recarregue a pagina")
        g.user = None
        uid = session.get("uid")
        if uid:
            if time.time() - session.get("seen", 0) > IDLE_SECONDS:
                session.clear()
                flash("Sessão expirada por inatividade.")
                return redirect(url_for("login"))
            user = store.user(uid=uid)
            if not user or user["disabled"]:
                session.clear()
                return redirect(url_for("login"))
            session["seen"] = time.time()
            g.user = user
        g.nat_access = nat_view.permitted(g.user,env)
        public = request.endpoint in ("login", "login_2fa", "enroll", "static", "logout")
        if g.user is None and not public:
            return redirect(url_for("login"))
        if g.user is not None and g.user["must_change_password"] and request.endpoint not in ("password", "logout", "static"):
            return redirect(url_for("password"))

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                                   "script-src 'none'; frame-ancestors 'none'; form-action 'self'")
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        if not testing:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    @app.errorhandler(400)
    def bad_request(err):
        return render_template("message.html", title="Requisição recusada", text=str(err.description)), 400

    # ---------------------------------------------------------------- login
    def locked(username):
        by_ip, by_user = store.fails(client_ip(), username)
        return by_ip >= MAX_FAILS_IP or by_user >= MAX_FAILS_USER

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()[:40]
            password = request.form.get("password", "")
            if locked(username):
                flash("Muitas tentativas. Aguarde 15 minutos.")
                return render_template("login.html"), 429
            user = store.user(username=username) if USERNAME.match(username) else None
            ok = security.verify_password(password, user["pw_hash"] if user else security.DUMMY_HASH)
            if not user or not ok or user["disabled"]:
                store.fail(client_ip(), username)
                store.audit(username or "-", client_ip(), "login_falhou")
                flash("Usuário ou senha incorretos.")
                return render_template("login.html"), 401
            session.clear()                       # nova sessao: impede fixacao
            session.update(pre_uid=user["id"], pre_at=time.time(), csrf=security.new_csrf_token())
            return redirect(url_for("login_2fa" if user["totp_enabled"] else "enroll"))
        return render_template("login.html")

    def pending_user():
        uid = session.get("pre_uid")
        if not uid or time.time() - session.get("pre_at", 0) > 300:
            return None
        return store.user(uid=uid)

    def finish_login(user, step):
        if not store.use_totp_step(user["id"], step):
            return False
        store.clear_fails(user["username"])
        session.clear()
        session.update(uid=user["id"], seen=time.time(), csrf=security.new_csrf_token())
        store.audit(user["username"], client_ip(), "login")
        return True

    @app.route("/login/2fa", methods=["GET", "POST"])
    def login_2fa():
        user = pending_user()
        if not user or not user["totp_enabled"]:
            return redirect(url_for("login"))
        if request.method == "POST":
            if locked(user["username"]):
                flash("Muitas tentativas. Aguarde 15 minutos.")
                return render_template("login_2fa.html"), 429
            step = security.verify_totp(user["totp_secret"], request.form.get("code", ""), user["totp_last_step"])
            if step is not None and finish_login(user, step):
                return redirect(url_for("index"))
            store.fail(client_ip(), user["username"])
            store.audit(user["username"], client_ip(), "2fa_falhou")
            flash("Código inválido.")
            return render_template("login_2fa.html"), 401
        return render_template("login_2fa.html")

    @app.route("/login/enroll", methods=["GET", "POST"])
    def enroll():
        user = pending_user()
        if not user or user["totp_enabled"]:
            return redirect(url_for("login"))
        secret = session.get("enroll_secret") or security.new_totp_secret()
        session["enroll_secret"] = secret
        if request.method == "POST":
            step = security.verify_totp(secret, request.form.get("code", ""))
            if step is not None:
                store.set_totp(user["id"], secret, True)
                user = store.user(uid=user["id"])
                if finish_login(user, step):
                    flash("Autenticação em dois fatores ativada.")
                    return redirect(url_for("index"))
            store.fail(client_ip(), user["username"])
            flash("Código inválido. Confira o horário do celular e tente de novo.")
        import segno
        issuer = re.sub(r"[^\w .-]", "", ("OrbyFlow " + config_safe_name()).strip())[:40]
        uri = security.otpauth_uri(secret, user["username"], issuer)
        qr = segno.make(uri, error="m").svg_data_uri(scale=5, dark="#111", light="#fff")
        return render_template("enroll.html", qr=qr, secret=secret, username=user["username"])

    def config_safe_name():
        try:
            return config.bidir().get("provider_name", "").strip()
        except Exception:
            return ""

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.get("user"):
            audit("logout")
        session.clear()
        return redirect(url_for("login"))

    @app.route("/senha", methods=["GET", "POST"])
    def password():
        if request.method == "POST":
            if not security.verify_password(request.form.get("current", ""), g.user["pw_hash"]):
                flash("Senha atual incorreta.")
            elif request.form.get("new") != request.form.get("confirm"):
                flash("A confirmação não confere.")
            else:
                try:
                    store.set_password(g.user["id"], security.hash_password(request.form.get("new", "")))
                    audit("senha_alterada")
                    flash("Senha alterada.")
                    return redirect(url_for("index"))
                except ValueError as exc:
                    flash(str(exc))
        return render_template("password.html")

    # ---------------------------------------------------------------- paginas
    def safe(action, fn, ok_message):
        try:
            detail = fn()
            audit(action, detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False, default=str))
            flash(ok_message)
        except (ValueError, KeyError) as exc:
            flash("Não salvo: %s" % exc)

    @app.route("/")
    def index():
        status = {}
        for unit in SERVICES:
            try:
                out = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
                status[unit] = out.stdout.strip() or "desconhecido"
            except (OSError, subprocess.SubprocessError):
                status[unit] = "desconhecido"
        disk = shutil.disk_usage("/")
        return render_template("index.html", status=status, health=store.health(), events=store.recent_events(),
                               disk_pct=round(100 * disk.used / disk.total, 1), disk_free=disk.free / 1e9)

    @app.route("/rede", methods=["GET", "POST"])
    def network():
        cfg = config.bidir()
        profile = config.profile(cfg)
        if request.method == "POST":
            def apply():
                f = request.form
                new_cfg, new_prof = copy.deepcopy(cfg), copy.deepcopy(profile)
                new_cfg["provider_name"] = f.get("provider_name", "").strip()[:80]
                new_cfg["asns"] = parse_ints(f.get("asns", ""), 1, 4294967295)
                new_prof["protected_cidrs"] = parse_cidrs(f.get("protected_cidrs", ""), 4, allow_host=False)
                new_cfg["ipv6_protected_cidrs"] = parse_cidrs(f.get("ipv6_protected_cidrs", ""), 6, allow_host=False)
                new_prof["inside_private_cidrs"] = parse_cidrs(f.get("inside_private_cidrs", ""), 4, allow_host=False)
                new_cfg["extra_infrastructure_cidrs"] = parse_cidrs(f.get("extra_infrastructure_cidrs", ""))
                new_cfg["a10_sources"] = parse_ips(f.get("a10_sources", ""))
                pools, meta = [], {}
                for i in range(int(f.get("pool_rows", "0"))):
                    cidr = f.get("pool_cidr_%d" % i, "").strip()
                    if not cidr or f.get("pool_del_%d" % i):
                        continue
                    cidr = str(parse_cidrs(cidr, 4, allow_host=False)[0])
                    name = f.get("pool_name_%d" % i, "").strip() or cidr
                    users = int(f.get("pool_users_%d" % i, "32") or 32)
                    pools.append(cidr)
                    meta[cidr] = {"name": name[:64], "max_users_per_ip": users}
                new_prof["cgnat_pools"], new_prof["cgnat_pool_metadata"] = pools, meta
                config.save_network(new_cfg, new_prof)
                if set(new_prof["protected_cidrs"]) != set(profile["protected_cidrs"]):
                    try:
                        store.invalidate_reputation_cidr_check()
                    except Exception as exc:
                        flash("Aviso: consultas DNSBL/AbuseIPDB nao reagendadas (%s)." % str(exc)[:120])
                try:
                    store.sync_prefixes(new_cfg, new_prof)          # dashboards usam os blocos novos
                except Exception as exc:                             # nao desfaz a configuracao salva
                    flash("Aviso: blocos dos dashboards não atualizados (%s)." % str(exc)[:120])
                return {"antes": _net_summary(cfg, profile), "depois": _net_summary(new_cfg, new_prof)}
            safe("rede_alterada", apply, "Rede salva. Os serviços usam a configuração nova no próximo ciclo.")
            return redirect(url_for("network"))
        return render_template("network.html", cfg=cfg, profile=profile)

    @app.route("/bordas", methods=["GET", "POST"])
    def borders():
        cfg = config.bidir()
        if request.method == "POST":
            f = request.form
            if f.get("action") == "nome":
                def apply_name():
                    idx = int(f.get("if_index", ""))
                    name = f.get("if_name", "").strip()
                    if not 0 < idx < 4294967296 or not re.fullmatch(r"[\w./:() -]{1,128}", name):
                        raise ValueError("ifIndex ou nome inválido")
                    store.upsert_interface(idx, name)
                    return "ifIndex %d = %s" % (idx, name)
                safe("interface_nomeada", apply_name, "Nome salvo.")
            else:
                def apply_edges():
                    edges = sorted({int(x) for x in f.getlist("edge") if x.isdigit()})
                    extra = parse_ints(f.get("extra_edges", ""), 1, 4294967295)
                    edges = sorted(set(edges) | set(extra))
                    new = copy.deepcopy(cfg)
                    before = list(cfg["observation_ifindexes"]["in"])
                    new["observation_ifindexes"] = {"in": edges, "out": edges}
                    config.save_bidir(new)
                    return {"antes": before, "depois": edges}
                safe("bordas_alteradas", apply_edges, "Interfaces de borda salvas.")
            return redirect(url_for("borders"))
        names = {int(i): n for i, n in store.interfaces()}
        seen = {int(i): float(b or 0) for i, b in store.seen_interfaces()}
        edges = set(cfg["observation_ifindexes"]["in"])
        rows = sorted(set(names) | set(seen) | edges)
        return render_template("borders.html", rows=rows, names=names, seen=seen, edges=edges)

    @app.route("/regras", methods=["GET", "POST"])
    def rules():
        cfg = config.bidir()
        if request.method == "POST":
            f = request.form
            if f.get("action") == "calibracao":
                safe("calibracao_aplicada", lambda: config.apply_calibration() or "sem mudancas",
                     "Proposta de calibração aplicada.")
                return redirect(url_for("rules"))

            def apply():
                new = copy.deepcopy(cfg)
                new["cooldown_minutes"] = int(f.get("cooldown_minutes"))
                new["settle_minutes"] = int(f.get("settle_minutes"))
                for i, rule in enumerate(new["rules"]):
                    rule["enabled"] = f.get("r%d_enabled" % i) == "1"
                    rule["severity"] = f.get("r%d_severity" % i, rule["severity"])
                    rule["consecutive_minutes"] = int(f.get("r%d_consecutive" % i, rule["consecutive_minutes"]))
                    for scope, limits in rule["limits"].items():
                        for metric, _, cast in METRICS:
                            key = "r%d_%s_%s" % (i, scope, metric)
                            if metric in limits and f.get(key, "") != "":
                                limits[metric] = cast(f.get(key).replace(",", "."))
                for i, rule in enumerate(new["nat_rules"]):
                    rule["enabled"] = f.get("n%d_enabled" % i) == "1"
                    rule["severity"] = f.get("n%d_severity" % i, rule["severity"])
                    for metric in ("min_allocs_per_min", "min_active_ports"):
                        if metric in rule and f.get("n%d_%s" % (i, metric), "") != "":
                            rule[metric] = int(float(f.get("n%d_%s" % (i, metric))))
                config.save_bidir(new)
                return _rules_diff(cfg, new)
            safe("regras_alteradas", apply, "Regras salvas. O detector usa os valores novos no próximo minuto.")
            return redirect(url_for("rules"))
        proposal, report = config.calibration_proposal()
        return render_template("rules.html", cfg=cfg, proposal=proposal, report=report)

    @app.route("/telegram", methods=["GET", "POST"])
    def telegram():
        current = config.telegram()
        if request.method == "POST":
            f = request.form
            if f.get("action") in ("teste", "chats"):
                try:
                    from ..notify_telegram import Formatter, Settings, Telegram
                    if f.get("action") == "teste":
                        s = Settings.from_env(current)
                        (telegram_factory or Telegram)(s.token, s.chats).send(
                            Formatter(s).header("🛡️", "Teste do painel OrbyFlow") + "\nEnviado por %s." % g.user["username"])
                        flash("Mensagem de teste enviada.")
                        audit("telegram_teste")
                    else:
                        token = current.get("TELEGRAM_BOT_TOKEN", "")
                        updates = (telegram_factory or Telegram)(token, []).call("getUpdates", {"timeout": 0}) or []
                        found = {}
                        for upd in updates:
                            msg = upd.get("message") or upd.get("channel_post") or upd.get("my_chat_member") or {}
                            chat = msg.get("chat") or {}
                            if chat.get("id") is not None:
                                found[str(chat["id"])] = chat.get("title") or chat.get("username") or chat.get("first_name") or ""
                        flash("Chats encontrados: " + (", ".join("%s (%s)" % kv for kv in found.items())
                                                        or "nenhum — mande uma mensagem ao bot e tente de novo"))
                except Exception as exc:
                    flash("Falhou: %s" % exc)
                return redirect(url_for("telegram"))

            def apply():
                token = f.get("token", "").strip() or current.get("TELEGRAM_BOT_TOKEN", "")
                if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{30,}", token):
                    raise ValueError("token do bot com formato inválido")
                chats = ",".join(c.strip() for c in re.split(r"[\s,;]+", f.get("chats", "")) if c.strip())
                if not re.fullmatch(r"-?\d+(,-?\d+)*", chats):
                    raise ValueError("chat_id deve ser numérico (grupos começam com -100)")
                sev = f.get("min_severity", "high")
                if sev not in ("warning", "high", "critical"):
                    raise ValueError("severidade inválida")
                reminder, close = int(f.get("reminder", "30")), int(f.get("close", "20"))
                if not (5 <= reminder <= 1440 and 5 <= close <= 1440):
                    raise ValueError("lembrete e encerramento entre 5 e 1440 minutos")
                grafana = f.get("grafana_url", "").strip()
                if grafana and not re.fullmatch(r"https?://[\w.:\-\[\]]+(/[\w./-]*)?", grafana):
                    raise ValueError("URL do Grafana inválida")
                values = {"TELEGRAM_BOT_TOKEN": token, "TELEGRAM_CHAT_IDS": chats, "ORBYMON_NOTIFY_MIN_SEVERITY": sev,
                          "ORBYMON_NOTIFY_REMINDER_MIN": reminder, "ORBYMON_NOTIFY_CLOSE_AFTER_MIN": close,
                          "ORBYMON_GRAFANA_URL": grafana, "ORBYMON_TZ": current.get("ORBYMON_TZ", "America/Bahia"),
                          "ORBYMON_SITE_NAME": f.get("site", "").strip()[:60]}
                scan_reminder=int(f.get("scan_reminder","60"))
                if not 30<=scan_reminder<=1440: raise ValueError("Intervalo de scans entre 30 e 1440 minutos")
                values.update(ORBYMON_NOTIFY_SCAN_TCP="1" if f.get("scan_tcp")=="1" else "0",
                              ORBYMON_NOTIFY_SCAN_UDP="1" if f.get("scan_udp")=="1" else "0",
                              ORBYMON_NOTIFY_SCAN_AUDIT="1" if f.get("scan_audit")=="1" else "0",
                              ORBYMON_NOTIFY_SCAN_REMINDER_MIN=str(scan_reminder),
                              ORBYMON_NOTIFY_C2_NETMAP="1" if f.get("c2_netmap")=="1" else "0",
                               ORBYMON_NOTIFY_C2_EVENTS="1" if f.get("c2_events")=="1" else "0")
                # Opcional: atividade OBSERVADA na faixa de portas, nunca
                # percentual de traducoes simultaneas no CGNAT.
                pct=int(f.get("port_diversity_pct","80"))
                minimum=int(f.get("port_diversity_min","300"))
                if not 70<=pct<=100 or not 100<=minimum<=10000:
                    raise ValueError("Limites de diversidade de portas invalidos")
                values.update(ORBYMON_NOTIFY_PORT_DIVERSITY="1" if f.get("port_diversity")=="1" else "0",
                              ORBYMON_PORT_DIVERSITY_PCT=str(pct),
                              ORBYMON_PORT_DIVERSITY_MIN_PORTS=str(minimum))
                config.save_telegram({**current,**values})
                shown = dict(values, TELEGRAM_BOT_TOKEN="(alterado)" if f.get("token", "").strip() else "(mantido)")
                return shown
            safe("telegram_alterado", apply, "Telegram salvo. Vale a partir da próxima verificação (30 s).")
            return redirect(url_for("telegram"))
        masked = current.get("TELEGRAM_BOT_TOKEN", "")
        masked = (masked.split(":")[0] + ":••••••" + masked[-4:]) if masked else ""
        return render_template("telegram.html", t=current, masked=masked)

    @app.route("/retencao", methods=["GET", "POST"])
    def retention():
        if request.method == "POST":
            def apply():
                log_days, flow_days = int(request.form.get("log_days", "")), int(request.form.get("flow_days", ""))
                config.save_retention(log_days, flow_days)
                return {"logs_nat_dias": log_days, "fluxos_dias": flow_days}
            safe("retencao_alterada", apply, "Retenção salva.")
            return redirect(url_for("retention"))
        r = config.retention()
        return render_template("retention.html", r=r, cfg=config.bidir())

    @app.route("/usuarios", methods=["GET", "POST"])
    def users():
        if request.method == "POST":
            f = request.form
            action = f.get("action")
            target = store.user(uid=int(f.get("uid", "0"))) if f.get("uid") else None

            def apply():
                if action == "criar":
                    username = f.get("username", "").strip().lower()
                    if not USERNAME.match(username):
                        raise ValueError("usuário: 3 a 40 caracteres (letras minúsculas, números, . _ -)")
                    if store.user(username=username):
                        raise ValueError("usuário já existe")
                    store.create_user(username, security.hash_password(f.get("password", "")), must_change=True)
                    return "criado %s" % username
                if not target:
                    raise ValueError("usuário não encontrado")
                if int(target["id"]) in nat_view.allowed_ids(env) and action in ("desativar","reset2fa","excluir"):
                    raise ValueError("Conta autorizada para CGNAT: gestão somente pelo administrador do servidor.")
                if target["id"] == g.user["id"] and action in ("desativar", "excluir"):
                    raise ValueError("você não pode desativar ou excluir a si mesmo")
                if action == "desativar":
                    store.set_disabled(target["id"], not target["disabled"])
                elif action == "reset2fa":
                    store.set_totp(target["id"], None, False)
                elif action == "excluir":
                    store.delete_user(target["id"])
                else:
                    raise ValueError("ação inválida")
                return "%s %s" % (action, target["username"])
            safe("usuario_" + str(action), apply, "Feito.")
            return redirect(url_for("users"))
        return render_template("users.html", users=store.users())

    @app.route("/auditoria")
    def audit_page():
        return render_template("audit.html", rows=store.audit_list())

    # ---------------------------------------------------------------- etapa 2: reputacao e investigacao
    @app.route("/reputacao", methods=["GET", "POST"])
    def reputation():
        from ..reputation import DNSBLS, SOURCES
        from .reputation_view import parse_filters, public_query_filters
        current = config.reputation()
        names = [x.name for x in SOURCES] + [x.name for x in DNSBLS] + ["abuseipdb"]
        if request.method == "POST":
            f = request.form

            def apply():
                key = "" if f.get("clear_key") else (f.get("abuseipdb_key", "").strip() or current.get("ABUSEIPDB_API_KEY", ""))
                if key and not re.fullmatch(r"[A-Za-z0-9]{40,128}", key):
                    raise ValueError("chave do AbuseIPDB com formato inválido")
                dqs_key = "" if f.get("clear_spamhaus_key") else (
                    f.get("spamhaus_dqs_key", "").strip() or current.get("SPAMHAUS_DQS_KEY", ""))
                if dqs_key and not re.fullmatch(r"[A-Za-z0-9]{26}", dqs_key):
                    raise ValueError("chave Spamhaus DQS: 26 caracteres alfanumericos (nao e token da API HTTPS)")
                from ..spamhaus_https import valid_key
                https_key = "" if f.get("clear_spamhaus_https_key") else (
                    f.get("spamhaus_https_key", "").strip() or current.get("SPAMHAUS_HTTPS_KEY", ""))
                if https_key and not valid_key(https_key):
                    raise ValueError("Token HTTPS Spamhaus invalido (use o Bearer completo, sem 'Bearer ')")
                every = int(f.get("heavy_every_h", "6"))
                if not 1 <= every <= 168:
                    raise ValueError("intervalo das DNSBL entre 1 e 168 horas")
                enabled = set(f.getlist("src"))
                disabled = [n for n in names if n not in enabled]
                config.save_reputation({"ORBYMON_REP_DISABLED": ",".join(disabled),
                                        "ORBYMON_REP_DNSBL": "1" if f.get("dnsbl") else "0",
                                        "ORBYMON_REP_HEAVY_EVERY_H": every, "ABUSEIPDB_API_KEY": key,
                                        "SPAMHAUS_DQS_KEY": dqs_key,
                                        "SPAMHAUS_HTTPS_KEY": https_key})
                if dqs_key != current.get("SPAMHAUS_DQS_KEY", ""):
                    try:
                        store.invalidate_reputation_dnsbl_check()
                    except Exception as exc:
                        flash("Aviso: nova consulta DNSBL pendente do proximo intervalo (%s)." % str(exc)[:90])
                return {"desativadas": disabled, "dnsbl": bool(f.get("dnsbl")), "intervalo_h": every,
                        "abuseipdb": "configurada" if key else "sem chave",
                        "spamhaus_dqs": "configurada" if dqs_key else "sem chave",
                        "spamhaus_https": "configurada" if https_key else "sem chave"}
            safe("reputacao_alterada", apply, "Configuração salva. Vale na próxima verificação (de hora em hora).")
            return redirect(url_for("reputation"))
        try:
            filters = parse_filters(request.args, names)
        except ValueError as exc:
            abort(400, str(exc))
        rows = store.reputation_records(filters)
        active_groups = _group_listings([r for r in rows if r["saiu"] is None])
        removed_groups = _group_listings([r for r in rows if r["saiu"] is not None])
        disabled = {n.strip() for n in current.get("ORBYMON_REP_DISABLED", "").split(",") if n.strip()}
        key = current.get("ABUSEIPDB_API_KEY", "")
        dqs_key = current.get("SPAMHAUS_DQS_KEY", "")
        https_key = current.get("SPAMHAUS_HTTPS_KEY", "")
        return render_template("reputation.html", active=active_groups[:750], removed=removed_groups[:750],
                               active_count=len(active_groups), removed_count=len(removed_groups),
                               form=public_query_filters(filters), source_options=[
                                   (s.name, s.label) for s in SOURCES] +
                                   [(s.name, s.label) for s in DNSBLS] + [("abuseipdb", "AbuseIPDB")],
                               sources=store.reputation_sources(), feeds=SOURCES, dnsbls=DNSBLS, disabled=disabled,
                               dnsbl_on=current.get("ORBYMON_REP_DNSBL", "1") != "0",
                               every=current.get("ORBYMON_REP_HEAVY_EVERY_H", "6"),
                               key_masked=(key[:4] + "••••" + key[-4:]) if key else "",
                               dqs_masked=(dqs_key[:4] + "••••" + dqs_key[-4:]) if dqs_key else "",
                               spamhaus_https_set=bool(https_key))

    @app.route("/reputacao/spamhaus-consultar", methods=["POST"])
    def spamhaus_https_lookup():
        # Consulta manual de UM IP por vez: nao gastar milhares de chamadas
        # antes de saber a franquia contratada de API HTTPS.
        from ..spamhaus_https import check_ip
        key = config.reputation().get("SPAMHAUS_HTTPS_KEY", "")
        if not key:
            flash("Cadastre primeiro a chave de API HTTPS Spamhaus na pagina Reputacao.")
            return redirect(url_for("reputation"))
        ip = (request.form.get("ip") or "").strip()
        try:
            # Impedir URLs/parametros arbitrarios: apenas ip_address no helper.
            result = check_ip(ip, key)
            if result["listed"]:
                msg = "Spamhaus HTTPS: %s LISTADO (%s)." % (result["ip"], ", ".join(result["codes"]))
            elif result["pbl_only"]:
                msg = "Spamhaus HTTPS: %s consta apenas na PBL (politica de email; nao comprova abuso)." % result["ip"]
            else:
                msg = "Spamhaus HTTPS: %s nao consta na ZEN nesta consulta." % result["ip"]
            flash(msg)
            audit("spamhaus_https_consulta", result["ip"])
        except ValueError as exc:
            # Erros nao exibem URL autenticada nem chave do provedor.
            flash(str(exc))
        return redirect(url_for("reputation"))

    @app.route("/reputacao/exportar.csv")
    def reputation_export():
        from ..reputation import DNSBLS, SOURCES
        from .reputation_view import parse_filters, group_listings, csv_export
        names = [x.name for x in SOURCES] + [x.name for x in DNSBLS] + ["abuseipdb"]
        try:
            filters = parse_filters(request.args, names)
        except ValueError as exc:
            abort(400, str(exc))
        groups = group_listings(store.reputation_records(filters))
        content = csv_export(groups)
        return Response(content, content_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition":
                                 'attachment; filename="orbyflow-blacklists-%s.csv"' % filters["estado"]})

    @app.route("/ameacas", methods=["GET", "POST"])
    def threats():
        from ..customer_report import human_bytes
        from ..threat_intel import CATEGORIES, FEEDS
        current = config.threat()
        names = [x.name for x in FEEDS]
        if request.method == "POST":
            f = request.form

            def apply():
                key = "" if f.get("clear_key") else (f.get("threatfox_key", "").strip() or
                                                     current.get("THREATFOX_AUTH_KEY", ""))
                if key and not re.fullmatch(r"[A-Za-z0-9]{20,128}", key):
                    raise ValueError("Auth-Key ThreatFox com formato inválido")
                urlhaus_key = "" if f.get("clear_urlhaus_key") else (
                    f.get("urlhaus_key", "").strip() or current.get("URLHAUS_AUTH_KEY", ""))
                if urlhaus_key and not re.fullmatch(r"[A-Za-z0-9]{20,128}", urlhaus_key):
                    raise ValueError("Auth-Key URLhaus com formato invalido")
                every = int(f.get("refresh_h", "6"))
                if not 1 <= every <= 168:
                    raise ValueError("atualização das listas entre 1 e 168 horas")
                enabled = set(f.getlist("src"))
                disabled = [n for n in names if n not in enabled]
                config.save_threat({"ORBYMON_THREAT_DISABLED": ",".join(disabled), "ORBYMON_THREAT_REFRESH_H": every,
                                    "ORBYMON_THREAT_EVENTS_REPUTATION": "1" if f.get("events_rep") else "0",
                                    "THREATFOX_AUTH_KEY": key, "URLHAUS_AUTH_KEY": urlhaus_key})
                return {"desativadas": disabled, "atualizacao_h": every, "alerta_reputacao": bool(f.get("events_rep")),
                        "threatfox": "configurada" if key else "sem chave",
                        "urlhaus": "configurada" if urlhaus_key else "sem chave"}
            safe("ameacas_alteradas", apply, "Configuração salva. Vale na próxima execução (a cada 10 min).")
            return redirect(url_for("threats"))
        a = request.args
        cat = a.get("cat") if a.get("cat") in CATEGORIES else ""
        days = int(a.get("dias")) if a.get("dias") in ("1", "7", "30") else 7
        ip = (a.get("ip") or "").strip()[:45]
        if ip:
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                flash("IP inválido no filtro.")
                ip = ""
        disabled = {n.strip() for n in current.get("ORBYMON_THREAT_DISABLED", "").split(",") if n.strip()}
        summary = {r[0]: {"cpes": r[1], "pares": r[2], "remotos": r[3]} for r in store.threat_summary(days)}
        return render_template("threats.html", hits=store.threat_hits(cat, ip, days),
                               netmap_hits=getattr(store, "threat_netmap_hits", lambda *_: [])(cat, ip, days),
                               inbound=store.threat_inbound(cat, ip, days), summary=summary,
                               sources=store.threat_sources(), feeds=FEEDS, disabled=disabled, categories=CATEGORIES,
                               form={"cat": cat, "dias": str(days), "ip": ip},
                               every=current.get("ORBYMON_THREAT_REFRESH_H", "6"),
                               events_rep=current.get("ORBYMON_THREAT_EVENTS_REPUTATION", "0") == "1",
                               key_set=bool(current.get("THREATFOX_AUTH_KEY")),
                               urlhaus_key_set=bool(current.get("URLHAUS_AUTH_KEY")),
                               human_bytes=human_bytes)

    @app.route("/snmp", methods=["GET", "POST"])
    def snmp_page():
        from . import snmp_inventory as si
        import uuid
        import fcntl
        root = config.p.backups.parent
        path = root / "snmp-devices.json"
        if request.method == "POST":
            try:
                with (root / "snmp-config.lock").open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    cfg = si.read(path, {"devices": {}, "bound": ""})
                    action = request.form.get("action")
                    key = request.form.get("key", "")
                    if action == "save":
                        if key not in cfg["devices"]:
                            if len(cfg["devices"]) >= si.MAX_DEVICES:
                                raise ValueError("Limite de equipamentos")
                            key = uuid.uuid4().hex
                        old = cfg["devices"].get(key)
                        cfg["devices"][key] = si.validate(request.form, old)
                        if old and old["address"] != cfg["devices"][key]["address"] and cfg["bound"] == key:
                            cfg["bound"] = ""
                    elif action == "delete" and key in cfg["devices"]:
                        del cfg["devices"][key]
                        if cfg["bound"] == key:
                            cfg["bound"] = ""
                    elif action == "bind" and (key == "" or key in cfg["devices"]):
                        cfg["bound"] = key
                    elif action == "test" and key in cfg["devices"]:
                        device = cfg["devices"][key]
                        idx = int(request.form.get("index", "1"))
                        if not 1 <= idx < 4294967296:
                            raise ValueError("ifIndex inválido")
                        try:
                            result = si.walk(device, probe_index=idx)
                            flash("SNMP OK; ifIndex %d: %s" % (idx, result[str(idx)]["name"]))
                        except (OSError, RuntimeError, KeyError, subprocess.TimeoutExpired):
                            flash("Consulta SNMP falhou ou índice não existe. Confira IP, credenciais, contexto e ACL.")
                        return redirect(url_for("snmp_page"))
                    else:
                        raise ValueError("Ação inválida")
                    si.write(path, cfg)
                audit("snmp_config", action)
                flash("Configuração salva. Descoberta no próximo ciclo.")
            except (ValueError, OSError):
                flash("Não foi possível aplicar a configuração SNMP. Confira os campos.")
            return redirect(url_for("snmp_page"))
        cfg = si.read(path, {"devices": {}, "bound": ""})
        cache = si.read(root / "snmp-cache.json", {})
        devices = {k: {n:d[n] for n in ("name","address","version")} for k,d in cfg["devices"].items()}
        return render_template("snmp.html", devices=devices, bound=cfg["bound"], cache=cache)

    @app.route("/auditoria-firewall", methods=["GET", "POST"])
    def firewall_audit_page():
        from .. import firewall_audit as fa
        import fcntl
        if request.method == "POST":
            try:
                with (config.p.backups.parent / "firewall-audit.lock").open("a") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    rules = fa.load()
                    action = request.form.get("action")
                    if action == "add":
                        rules.append(dict(port=int(request.form.get("port", "")), name=request.form.get("name", "").strip(),
                                          scope=request.form.get("scope", ""), direction=request.form.get("direction", ""), enabled=True))
                    elif action in ("toggle", "delete"):
                        idx = int(request.form.get("index", "-1"))
                        if not 0 <= idx < len(rules):
                            raise ValueError("Regra inválida")
                        if action == "toggle":
                            rules[idx]["enabled"] = not rules[idx]["enabled"]
                        else:
                            rules.pop(idx)
                    else:
                        raise ValueError("Ação inválida")
                    config._write(fa.PATH, json.dumps(fa.validate(rules), ensure_ascii=False, indent=2) + "\n")
                audit("firewall_audit", action)
                flash("Regra salva. Nenhuma ACL foi alterada.")
            except (ValueError, OSError) as exc:
                flash(str(exc))
            return redirect(url_for("firewall_audit_page"))
        return render_template("firewall_audit.html", rules=fa.load())

    @app.route("/politica-varreduras", methods=["GET","POST"])
    def scan_policy_page():
        from .. import scan_policy as sp, udp_policy as up
        import fcntl
        error=None
        try:
            if request.method=="POST":
                with (config.p.backups.parent / "scan-policy.lock").open("a") as lock:
                    fcntl.flock(lock,fcntl.LOCK_EX)
                    p=sp.load()
                    action=request.form.get("action")
                    if action=="udp":
                        udp=up.validate(dict(horizontal_min=int(request.form.get("udp_horizontal","")),vertical_min=int(request.form.get("udp_vertical","")),ports=[int(x.strip()) for x in request.form.get("udp_ports","").split(",") if x.strip()]))
                        config._write(up.PATH,json.dumps(udp,ensure_ascii=False,indent=2)+"\n")
                    elif action=="thresholds":
                        p["horizontal_min"]=int(request.form.get("horizontal_min",""))
                        p["vertical_min"]=int(request.form.get("vertical_min",""))
                        p["extra_ports"]=[int(x.strip()) for x in request.form.get("extra_ports","").split(",") if x.strip()]
                    elif action=="add":
                        p["known"].append(dict(src=request.form.get("src",""),dst=request.form.get("dst",""),direction=request.form.get("direction",""),port=int(request.form.get("port","")),reason=request.form.get("reason",""),expires=request.form.get("expires","")))
                    elif action=="delete":
                        idx=int(request.form.get("index","-1"))
                        if not 0<=idx<len(p["known"]): raise ValueError("Atividade inválida")
                        p["known"].pop(idx)
                    else: raise ValueError("Ação inválida")
                    if action!="udp": config._write(sp.PATH,json.dumps(sp.validate(p),ensure_ascii=False,indent=2)+"\n")
                audit("politica_varreduras",action)
                flash("Política salva. Nenhuma ACL alterada; atividades conhecidas não ocultam achados.")
                return redirect(url_for("scan_policy_page"))
            p=sp.load()
        except (ValueError,OSError) as exc:
            error=str(exc)
            try: p=sp.load()
            except (ValueError,OSError): p=sp.validate({})
        try: udp=up.load()
        except (ValueError,OSError):
            udp=up.validate({});error=error or "Política UDP inválida ou indisponível; revise antes de salvar."
        return render_template("scan_policy.html",policy=p,udp=udp,error=error)

    @app.route("/comportamento")
    def behavior_page():
        windows,events,error=[],[],None
        horizon=1;long_windows=[]
        try:
            horizon=int(request.args.get("hours","1"))
            if horizon not in (1,6,24): raise ValueError("Período inválido")
            if horizon!=1:
                long_windows=store._q("SELECT bucket_end,state,available,observed,signals,reason,checked_at FROM orby_behavior_long_windows WHERE horizon=%s ORDER BY bucket_end DESC LIMIT 24",(horizon,))
                raw=store._q("SELECT bucket_end,detail FROM orby_behavior_long_findings WHERE horizon=%s AND bucket_end>UTC_TIMESTAMP()-INTERVAL 24 HOUR ORDER BY bucket_end DESC,peers DESC LIMIT 101",(horizon,))
                events=[(t,json.loads(d)) for t,d in raw]
                return render_template("behavior_long.html",horizon=horizon,windows=long_windows,events=events[:100],limited=len(events)>100,error=None,timedelta=timedelta)
            windows=store._q("SELECT bucket_end,observed,signals,checked_at FROM orby_behavior_windows ORDER BY bucket_end DESC LIMIT 24",())
            raw=store._q("SELECT bucket_end,detail FROM orby_behavior_findings WHERE bucket_end>UTC_TIMESTAMP()-INTERVAL 24 HOUR ORDER BY bucket_end DESC,peers DESC LIMIT 101",())
            events=[(t,json.loads(d)) for t,d in raw]
        except Exception:
            app.logger.exception("Análise comportamental indisponível")
            error="Histórico indisponível; verifique instalação e serviço."
        if horizon in (6,24): return render_template("behavior_long.html",horizon=horizon,windows=long_windows,events=[],limited=False,error=error,timedelta=timedelta)
        return render_template("behavior.html",windows=windows,events=events[:100],limited=len(events)>100,error=error,timedelta=timedelta)

    @app.route("/varreduras-udp")
    def udp_watch_page():
        from .. import udp_watch as uw, udp_policy as up
        policy=up.validate({})
        windows,events,missing,error=[],[],[],None
        try:
            policy=up.load()
            end=uw.closed_end()
            first=end-timedelta(hours=24)+timedelta(minutes=10)
            windows=store._q("SELECT bucket_end,observed_in,observed_out,signals,checked_at FROM orby_udp_windows WHERE bucket_end>=%s AND bucket_end<=%s ORDER BY bucket_end DESC",(first,end))
            seen={r[0] for r in windows}
            missing=[first+timedelta(minutes=10*i) for i in range(144) if first+timedelta(minutes=10*i) not in seen]
            raw=store._q("SELECT bucket_end,detail FROM orby_udp_findings WHERE bucket_end>=%s AND bucket_end<=%s ORDER BY bucket_end DESC,records DESC LIMIT 100",(first,end))
            events=[(t,json.loads(d)) for t,d in raw]
        except Exception:
            app.logger.exception("Detector UDP indisponível")
            error="Histórico UDP indisponível; confira instalação e serviço."
        return render_template("udp_watch.html",windows=windows,events=events,missing=missing,error=error,ports=policy["ports"],hmin=policy["horizontal_min"],vmin=policy["vertical_min"],timedelta=timedelta)

    @app.route("/varreduras", methods=["GET", "POST"])
    def scan_watch_page():
        from datetime import timezone
        from zoneinfo import ZoneInfo
        from .. import scan_watch as sw
        from ..abuse_lookup import parse_time
        form = {k: request.form.get(k, "") for k in
                ("source_ip", "target_ip", "port", "start", "end", "tz")}
        form["tz"] = form["tz"] if form["tz"] in TZ_CHOICES else "UTC"
        windows, findings, smtp_findings, firewall_findings, rows, error, history_error = [], [], [], [], [], None, None
        try:
            windows = store._q("SELECT bucket_end,observed,signals,checked_at FROM orby_scan_windows "
                               "ORDER BY bucket_end DESC LIMIT 12")
            raw = store._q("SELECT bucket_end,detail FROM orby_scan_findings "
                           "WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR AND kind NOT IN ('smtp25','firewall') "
                           "ORDER BY bucket_end DESC,records DESC LIMIT 100")
            findings = [(t, json.loads(d)) for t, d in raw]
            smtp_raw = store._q("SELECT bucket_end,detail FROM orby_scan_findings "
                                "WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR AND kind='smtp25' "
                                "ORDER BY bucket_end DESC, direction DESC, records DESC LIMIT 100")
            smtp_findings = [(t, json.loads(d)) for t, d in smtp_raw]
            firewall_raw = store._q("SELECT bucket_end,detail FROM orby_scan_findings "
                                    "WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR AND kind='firewall' "
                                    "ORDER BY bucket_end DESC,records DESC LIMIT 100")
            firewall_findings = [(t, json.loads(d)) for t, d in firewall_raw]
        except Exception:
            app.logger.exception("Histórico de varreduras indisponível")
            history_error = "Histórico indisponível: confira instalação e serviço scan-watch."
        if request.method == "POST":
            try:
                tz = timezone.utc if form["tz"] == "UTC" else ZoneInfo(form["tz"])
                start = parse_time(form["start"], tz)
                end = parse_time(form["end"], tz)
                if start is None or end is None or end <= start:
                    raise ValueError("informe início e fim válidos")
                begin = start.replace(second=0, microsecond=0)
                stop = end.replace(second=0, microsecond=0) + (
                    timedelta(minutes=1) if end.second or end.microsecond else timedelta(0))
                cfg = config.bidir()
                nets = sw.networks(cfg, config.profile(cfg))
                for direction in ("in", "out"):
                    sql, params = sw.query(cfg, nets, begin, stop, direction, automatic=False,
                                           source_ip=form["source_ip"].strip(), target_ip=form["target_ip"].strip(),
                                           port=int(form["port"]) if form["port"].strip() else None)
                    result = store._q(sql, params)
                    if len(result) > sw.MAX_ROWS:
                        raise ValueError("muitos resultados; reduza a janela")
                    rows.extend(sw.annotate((dict(zip(sw.FIELDS, r)) for r in result), nets, direction))
                if len(rows) > 500:
                    raise ValueError("mais de 500 pares; refine IP, porta ou horário para exibir todos")
                rows.sort(key=lambda r: (r["first"], r["src_ip"], r["dst_ip"], r["dst_port"]))
                audit("consulta_varreduras", "IP origem %s destino %s, %s a %s UTC" %
                      (form["source_ip"], form["target_ip"], begin, stop))
            except ValueError as exc:
                rows, error = [], str(exc)
            except Exception:
                app.logger.exception("Consulta de evidências de varredura falhou")
                rows, error = [], "Consulta indisponível; verifique a coleta F2 e o log do painel."
        from . import snmp_inventory as si
        try:
            interface_names = si.bound_names(config.p.backups.parent)
        except (OSError, ValueError):
            interface_names = {}
        return render_template("scan_watch.html", interface_names=interface_names, windows=windows, findings=findings, smtp_findings=smtp_findings, firewall_findings=firewall_findings, rows=rows,
                               history_error=history_error, error=error, form=form, tz_choices=TZ_CHOICES,
                               requested=request.method == "POST", kinds=sw.KINDS, timedelta=timedelta)

    @app.route("/cgnat-seguranca")
    def mikrotik_security_page():
        if not g.nat_access:
            abort(403)
        from . import nat_security_view as view
        error=None;report=None;names=[];selected="";kind=request.args.get("kind","all")
        try:
            audit("cgnat_seguranca_consulta","consulta de ocorrências")
            names,selected,report=view.read(request.args.get("window",""),kind)
        except ValueError as exc:
            error=str(exc)
        except Exception:
            error="Resultados indisponíveis; confira o serviço de segurança NAT."
        return render_template("mikrotik_security.html",report=report,names=names,selected=selected,kind=kind,labels=view.LABELS,error=error,fmt=view.fmt)

    @app.route("/cgnat-pesquisa")
    def cgnat_search_page():
        if not g.nat_access:
            abort(403)
        from . import cgnat_search as search
        from ..cgnat_outbound import load
        from zoneinfo import ZoneInfo
        f={k:request.args.get(k,"")[:80] for k in ("src","dst","sport","dport","proto","severity","iface","start","end")}
        f["period"]=request.args.get("period","1h")[:12]
        rows=[];limited=False;error=None
        try:
            f,begin,end=search.filters(f,ZoneInfo(load()["zone"]))
            rows,limited=search.search(store,f,begin,end)
            audit("cgnat_saida_consulta","pesquisa evidencias")
            if request.args.get("format")=="csv":
                return Response(search.csv_text(rows),mimetype="text/csv",
                    headers={"Content-Disposition":"attachment; filename=orbyflow-cgnat-evidencias.csv",
                             "Cache-Control":"no-store","X-Results-Limited":str(int(limited))})
        except ValueError as exc:
            error=str(exc)
        except Exception:
            app.logger.warning("Pesquisa CGNAT indisponivel")
            error="Consulta indisponivel ou limite de tempo atingido; reduza o periodo e tente novamente."
        return render_template("cgnat_search.html",f=f,rows=rows,limited=limited,error=error,
                               presets=search.PRESETS)

    @app.route("/cgnat-netmap", methods=["GET","POST"])
    def cgnat_netmap_page():
        if not g.nat_access:
            abort(403)
        from datetime import datetime,timezone
        from itsdangerous import URLSafeTimedSerializer,BadSignature
        from .. import netmap_versions as versions
        from ..netmap_lookup import import_text
        from ..cgnat_outbound import load,effective_pools
        preview,token,error=None,None,None
        rules=[]
        history=[]
        serializer=URLSafeTimedSerializer(app.secret_key,salt="orby-netmap-review-v1")
        try:
            cfg=load()
            pools=effective_pools(cfg,config.profile(config.bidir()))
            history=store.with_connection(versions.history)
            current=history[0][0] if history else 0
            if request.method=="POST":
                action=request.form.get("action")
                if action=="preview":
                    uploaded=request.files.get("export")
                    pasted=request.form.get("export_text","")
                    if uploaded and uploaded.filename and pasted.strip():
                        raise ValueError("Envie o arquivo ou cole o export, não ambos.")
                    if uploaded and uploaded.filename:
                        content=uploaded.stream.read(220000)
                        if len(content)>=220000: raise ValueError("Export muito grande.")
                        try: pasted=content.decode("utf-8-sig")
                        except UnicodeDecodeError: raise ValueError("Export deve estar em UTF-8.") from None
                    obj=import_text(pasted,datetime.now(timezone.utc).isoformat())
                    preview=versions.validate_candidate(obj,pools)
                    rules=obj["rules"]
                    token=serializer.dumps(dict(uid=g.user["id"],base=current,obj=obj))
                    if len(token)>220000: raise ValueError("Prévia muito grande.")
                elif action=="activate":
                    if request.form.get("confirmed")!="yes":
                        raise ValueError("Confirme a revisão e a vigência das regras.")
                    try:
                        signed=serializer.loads(request.form.get("review",""),max_age=900)
                    except BadSignature:
                        raise ValueError("Prévia inválida ou expirada; importe novamente.") from None
                    if signed["uid"]!=g.user["id"]: abort(403)
                    ident=store.with_connection(lambda db: versions.activate(
                        db,signed["obj"],pools,g.user["username"],signed["base"]))
                    audit("netmap_ativado","versao="+str(ident))
                    flash("NETMAP ativado por tempo indeterminado. Próximas janelas usarão a nova versão.")
                    return redirect(url_for("cgnat_netmap_page"))
                else:
                    raise ValueError("Operação inválida.")
        except ValueError as exc:
            error=str(exc)
        except Exception as exc:
            # Preserve HTTP authorization errors and never log exports or tokens.
            from werkzeug.exceptions import HTTPException
            if isinstance(exc,HTTPException): raise
            app.logger.warning("NETMAP gestão indisponível: %s",type(exc).__name__)
            error="Gestão NETMAP indisponível; confira instalação e permissões."
        return render_template("cgnat_netmap.html",history=history,preview=preview,
                               rules=rules,review=token,error=error)

    @app.route("/cgnat-saida")
    def cgnat_outbound_page():
        if not g.nat_access:
            abort(403)
        from datetime import datetime,timezone
        from zoneinfo import ZoneInfo
        rows,reports,error=[],[],None
        selected=request.args.get("day","")[:10]
        try:
            from ..cgnat_outbound import load
            cfg=load()
            zone=ZoneInfo(cfg["zone"])
            now=datetime.now(timezone.utc).astimezone(zone)
            day=datetime.strptime(selected,"%Y-%m-%d").date() if selected else now.date()
            if not now.date()-timedelta(days=7)<=day<=now.date():
                raise ValueError("Dia fora dos sete dias")
            start=datetime.combine(day,datetime.min.time(),zone).astimezone(timezone.utc).replace(tzinfo=None)
            end=start+timedelta(days=1)
            rows=store._q("SELECT bucket_end,if_index,state,signals,checked_at FROM orby_cgnat_outbound_windows WHERE bucket_end>%s AND bucket_end<=%s ORDER BY bucket_end DESC,if_index LIMIT 5760",(start,end))
            selected=day.isoformat()
            window=request.args.get("window","")[:19]
            if window:
                t=datetime.strptime(window,"%Y-%m-%dT%H:%M:%S")
                if not start<t<=end: raise ValueError("Janela fora do dia")
            else:
                t=rows[0][0] if rows else None
            if t:
                reports=[json.loads(r[0]) for r in store._q("SELECT detail FROM orby_cgnat_outbound_windows WHERE bucket_end=%s ORDER BY if_index",(t,))]
            from . import cgnat_snmp
            for report in reports:
                try:
                    private_rows=store._q("SELECT detail FROM orbymon_private.orby_cgnat_private_windows WHERE bucket_end=%s AND if_index=%s",(t,report["interface"]["index"]))
                    report["private_analysis"]=json.loads(private_rows[0][0]) if private_rows else None
                except Exception:
                    report["private_analysis"]=None
                try:
                    first=datetime.fromisoformat(report["begin"]).replace(tzinfo=timezone.utc)
                    last=datetime.fromisoformat(report["end"]).replace(tzinfo=timezone.utc)
                    report["snmp"]=cgnat_snmp.samples(cgnat_snmp.ROOT,report["interface"]["index"],first,last)
                    for sample in report["snmp"]:
                        sample["local"]=datetime.fromtimestamp(sample["at"],zone).strftime("%H:%M:%S")
                    report["snmp_comparison"]=cgnat_snmp.compare_window(report,report["snmp"])
                    from . import cgnat_zabbix
                    report["zabbix"]=cgnat_zabbix.samples(cgnat_snmp.ROOT,first,last)
                    for sample in report["zabbix"]:
                        sample["local"]=datetime.fromtimestamp(sample["at"],zone).strftime("%H:%M:%S")
                except (OSError,ValueError,KeyError):
                    report["snmp"]=[]
            def local(t):
                return t.replace(tzinfo=timezone.utc).astimezone(zone).strftime("%d/%m %H:%M")
            windows=[dict(label=local(r[0]),value=r[0].isoformat(),index=r[1],state=r[2],signals=r[3]) for r in rows]
            audit("cgnat_saida_consulta","janela passiva")
            return render_template("cgnat_outbound.html",windows=windows,reports=reports,day=selected,error=None)
        except ValueError as exc:
            error=str(exc)
        except Exception:
            app.logger.warning("CGNAT saida indisponivel")
            error="Historico indisponivel; confira instalacao e permissoes."
        return render_template("cgnat_outbound.html",windows=[],reports=[],day=selected,error=error)

    @app.route("/cgnat-linha-base")
    def cgnat_baseline_page():
        """Painel passivo 24h; nenhum limiar altera deteccao ou mitigacao."""
        if not g.nat_access:
            abort(403)
        from datetime import datetime, timezone
        coverage, origins, peers, error = None, [], [], None
        sufficient = False
        try:
            coverage = store._q("""
SET STATEMENT max_statement_time=10 FOR
SELECT COUNT(DISTINCT bucket_end),MIN(bucket_end),MAX(bucket_end),
       COUNT(DISTINCT private_ip)
FROM orby_cgnat_port_activity_view
WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR
""", one=True)
            coverage = coverage or (0, None, None, 0)
            windows = int(coverage[0])
            oldest, newest = coverage[1], coverage[2]
            span_hours = ((newest-oldest).total_seconds()/3600
                          if newest and oldest else 0.0)
            # "Baseline" requires a complete-day span and at least 200/288
            # five-minute windows. Until then, all values are provisional.
            sufficient = bool(span_hours >= 23.0 and windows >= 200)
            origins = store._q("""
SET STATEMENT max_statement_time=10 FOR
SELECT private_ip,public_ip,protocol,allocated_ports,
       COUNT(DISTINCT bucket_end) AS janelas,
       ROUND(AVG(distinct_ports),1) AS media_portas,
       MAX(distinct_ports) AS pico_portas,
       ROUND(AVG(observed_pct),2) AS media_pct,
       MAX(observed_pct) AS pico_pct,
       SUM(observed_pct>=20) AS janelas_acima_20,
       MAX(bucket_end) AS ultima_janela
FROM orby_cgnat_port_activity_view
WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR
GROUP BY private_ip,public_ip,protocol,allocated_ports
ORDER BY pico_pct DESC,janelas DESC
LIMIT 40
""")
            # Deliberately separate: this table only holds top-six endpoints
            # from origins with >=20 distinct public source ports per window.
            peers = store._q("""
SET STATEMENT max_statement_time=10 FOR
SELECT private_ip,remote_ip,remote_port,protocol,
       COUNT(DISTINCT bucket_end) AS janelas,
       MAX(distinct_ports) AS pico_portas,
       SUM(flow_records) AS registros,
       MAX(bucket_end) AS ultima_janela
FROM orbymon_private.orby_cgnat_port_destinations
WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR
GROUP BY private_ip,remote_ip,remote_port,protocol
HAVING COUNT(DISTINCT bucket_end)>=3
ORDER BY janelas DESC,pico_portas DESC
LIMIT 40
""")
            audit("cgnat_linha_base_consulta","24h observacao passiva")
        except Exception as exc:
            app.logger.warning("CGNAT linha-base indisponivel: %s", type(exc).__name__)
            error="Consulta indisponível ou demorou demais. Confira o banco e o histórico."
        return render_template("cgnat_baseline.html",
                               coverage=coverage, origins=origins,
                               peers=peers, sufficient=sufficient,
                               error=error)

    @app.route("/cgnat-portas-investigar", methods=["GET", "POST"])
    def cgnat_ports_investigate():
        """Investigação histórica restrita por IP privado; não altera roteadores."""
        if not g.nat_access:
            abort(403)
        ip_text = ""
        activity, destinations, error = [], [], None
        if request.method == "POST":
            try:
                ip_text = request.form.get("ip", "").strip()[:45]
                ip_obj = ipaddress.ip_address(ip_text)
                if ip_obj.version != 4:
                    raise ValueError("Informe um IP privado IPv4 válido.")
                ip_text = str(ip_obj)
                # Evitar IP do assinante em URL, log e histórico de navegação.
                audit("cgnat_portas_consulta", "consulta histórica privada")
                activity = store._q("""
SET STATEMENT max_statement_time=5 FOR
SELECT bucket_end,public_ip,protocol,distinct_ports,allocated_ports,
       observed_pct,flow_records,if_index,mapping_effective_utc
FROM orby_cgnat_port_activity_view
WHERE private_ip=%s AND bucket_end>=UTC_TIMESTAMP()-INTERVAL 7 DAY
ORDER BY bucket_end DESC,distinct_ports DESC LIMIT 200
""", (ip_text,))
                destinations = store._q("""
SET STATEMENT max_statement_time=5 FOR
SELECT bucket_end,protocol,public_ip,remote_ip,remote_port,distinct_ports,
       flow_records,bytes_est,packets_est,first_seen,last_seen,
       destinations_total,public_ports_sample,tcp_flags_summary
FROM orbymon_private.orby_cgnat_port_destinations
WHERE private_ip=%s AND bucket_end>=UTC_TIMESTAMP()-INTERVAL 7 DAY
ORDER BY bucket_end DESC,distinct_ports DESC LIMIT 200
""", (ip_text,))
            except ValueError:
                error = "Informe um endereço IPv4 válido."
            except Exception as exc:
                app.logger.warning("CGNAT histórico de destinos indisponível: %s",
                                   type(exc).__name__)
                error = "Consulta indisponível. Verifique a instalação e os privilégios do banco."
        return render_template("cgnat_ports_investigate.html",
                               ip=ip_text, activity=activity,
                               destinations=destinations, error=error)

    @app.route("/cgnat-mikrotik", methods=["GET","POST"])
    def mikrotik_nat_page():
        if not g.nat_access:
            abort(403)
        from datetime import datetime, timezone
        now=datetime.now(timezone.utc)
        form=dict(mode="public",ip="",public_port="",protocol="tcp",start=now.isoformat(timespec="milliseconds"),end=now.isoformat(timespec="milliseconds"),remote="",remote_port="")
        result,error,identity=None,None,None
        if request.method=="POST":
            form.update({k:request.form.get(k,"")[:100] for k in form})
            try:
                # Do not put subscriber IPs in shared audit or URL/access logs.
                audit("cgnat_consulta", "modo="+("private" if form["mode"]=="private" else "public"))
                result=nat_view.search(nat_view.client(env),form,now)
                audit("cgnat_resultado","linhas=%d limitado=%s"%(len(result["rows"]),result["limited"]))
                if request.form.get("action")=="radius" and env.get("ORBYMON_NAT_RADIUS_ENABLED")=="1":
                    audit("cgnat_radius_consulta","consulta histórica sob demanda")
                    identity=nat_view.radius_candidates(result,form,config.radius())
                    audit("cgnat_radius_resultado","estado="+identity["state"])
            except ValueError as exc:
                result=None;error=str(exc)
            except Exception:
                result=None
                app.logger.warning("Consulta CGNAT indisponível")
                error="Consulta indisponível ou limite atingido. Reduza a janela ou confira o serviço."
        return render_template("mikrotik_nat.html",form=form,result=result,error=error,identity=identity,radius_enabled=env.get("ORBYMON_NAT_RADIUS_ENABLED")=="1")

    @app.route("/simulador-soc", methods=["GET","POST"])
    def simulator_page():
        from .. import soc_simulation as sim
        result = error = None
        form = request.form
        if request.method == "POST":
            try:
                if "%" in form.get("ip",""):
                    raise ValueError("Informe IP sem interface.")
                address = str(ipaddress.ip_address(form.get("ip","").strip()))
                hours = form.get("hours",type=int)
                if hours not in (1,6,24):
                    raise ValueError("Janela inválida.")
                mode, rules = sim.conditions(form)
                end = dt_now_utc().replace(second=0)
                audit("simulacao_soc",f"{hours}h {mode} {len(rules)} critérios")
                result = sim.replay(store._q,address,end-timedelta(hours=hours),end,mode,rules)
            except ValueError as exc:
                error = str(exc)
            except Exception as exc:
                app.logger.warning("Simulador SOC indisponível %s",type(exc).__name__)
                error = "Consulta indisponível. Confira o banco ou reduza o período."
        return render_template("soc_simulation.html",form=form,fields=sim.FIELDS,
                               defaults={"1":"listed_port","2":"repeated"},result=result,error=error)

    @app.route("/evidencias-ip", methods=["GET","POST"])
    def ip_evidence_page():
        from .. import ip_evidence as ie, ip_class, investigation_reports as reports
        from . import ptr_lookup
        from ipaddress import ip_address
        form=request.form if request.method=="POST" else request.args
        ip=form.get("ip","").strip()[:100]
        hours=24
        result,ptr,error=None,None,None
        try:
            hours=int(form.get("hours","24"))
            if ip:
                if "%" in ip:
                    raise ValueError("Informe IP sem interface.")
                ip=str(ip_address(ip))
                cfg=config.bidir()
                result=ie.collect(store._q,cfg,config.profile(cfg),ip,hours,nat_access=g.nat_access)
                result["rates"] = reports.overview(result)
                result["ip_type"] = ip_class.CHOICES[ip_class.classify(ip)]
                result["lookup"] = ip_class.classify(ip) in ("private","shared") and ":" not in ip
                try:
                    ptr=ptr_lookup.lookup(ip,config.p.backups.parent,refresh=request.method=="POST" and form.get("action")=="ptr")
                except (OSError,ValueError):
                    ptr=dict(status="Cache PTR indisponível",names=[])
                if request.method=="POST":
                    action = form.get("action")
                    audit("evidencias_ip",str(hours)+"h "+(action if action in ("soc","client","ptr","report") else "consulta"))
                    if action in ("soc","client"):
                        body = reports.pdf(result,client=action=="client")
                        return Response(body,content_type="application/pdf",
                                        headers={"Content-Disposition":f"attachment; filename=orbyflow-{action}.pdf"})
                    if form.get("action")=="report":
                        return Response(ie.render_report(result,ptr),content_type="text/plain; charset=utf-8",headers={"Content-Disposition":"attachment; filename=orbyflow-evidencias-ip.txt","Cache-Control":"no-store"})
        except ValueError as exc:
            error=str(exc)
        except Exception:
            app.logger.exception("Investigação consolidada indisponível")
            error="Investigação indisponível; confira a configuração."
        return render_template("ip_evidence.html",ip=ip,hours=hours,result=result,ptr=ptr,error=error)

    @app.route("/central-investigacao", methods=["GET","POST"])
    def investigation_center():
        from .. import investigation_cases as ic
        from ..scan_watch import KINDS
        result,error,rows,limited,selected=None,None,[],False,None
        coverage=None
        subscriber_analysis=None
        protocol="tcp"
        hours=24
        try:
            hours=int(request.args.get("hours","24"))
            protocol=(request.form if request.method=="POST" else request.args).get("protocol","tcp")
            ic.tables(protocol)
            if request.method=="POST":
                selected=ic.key(request.form)
                state,msg=ic.note(request.form)
                ic.add_note(store._q,selected,state,msg,g.user["username"],protocol)
                audit("validacao_investigacao",protocol+" "+"%s %s %s %s: %s"%(*selected,state))
                return redirect(url_for("investigation_center",ip=selected[0],direction=selected[1],kind=selected[2],target=selected[3],protocol=protocol))
            rows,limited=ic.list_cases(store._q,hours,protocol)
            from ..scan_coverage import coverage as get_coverage
            coverage=get_coverage(store._q,hours) if protocol=="tcp" else None
            if request.args.get("ip"):
                selected=ic.key(request.args)
                result=ic.detail(store._q,selected,protocol)
                # Sem escrita/mitigação. Analisa até três janelas por consulta,
                # apenas se o IP público for um pool CGNAT com porta preservada.
                from ..scan_subscribers import candidate_windows
                cfg=config.bidir()
                subscriber_analysis=candidate_windows(
                    store._q,selected,result["events"],cfg,config.profile(cfg),protocol)
        except ValueError as exc:
            error=str(exc)
        except Exception:
            app.logger.exception("Central de investigação indisponível")
            error="Central indisponível; confira instalação das tabelas e log do painel."
        return render_template("investigation_center.html",rows=rows,limited=limited,selected=selected,result=result,error=error,hours=hours,kinds=KINDS,states=ic.STATES,coverage=coverage,timedelta=timedelta,protocol=protocol,subscriber_analysis=subscriber_analysis)

    @app.route("/trafego-portas", methods=["GET", "POST"])
    def ports_investigation():
        from datetime import datetime, timezone
        from .. import port_investigation as pi
        from . import snmp_inventory as si
        end=datetime.now(timezone.utc).replace(tzinfo=None,second=0,microsecond=0)-timedelta(minutes=3)
        form=dict(start=(end-timedelta(hours=1)).isoformat(timespec="minutes"),end=end.isoformat(timespec="minutes"),direction="out",protocol="both",src="",dst="",port="",asn="",country="",iface="",group="",
                  src_class="all",dst_class="all",src_family="all",dst_family="all")
        from ..attacks import service
        from zoneinfo import ZoneInfo
        result,error,labels,names=None,None,[],{}
        context, local_range, cfg, page, pages = None, "", {}, 1, 1
        try:
            cfg=config.bidir();profile=config.profile(cfg)
            labels=pi.options(cfg,profile)
            names=si.bound_names(config.p.backups.parent)
            if request.method=="GET":
                for k in ("src","dst","port","protocol","direction","start","end"):
                    if k in request.args: form[k]=request.args[k][:100]
            else:
                form.update({k:request.form.get(k,"")[:128] for k in form})
                opts=pi.parse(form,labels)
                context = pi.scope_context(cfg,profile,opts)
                local_range = " a ".join(opts[k].replace(tzinfo=timezone.utc).astimezone(
                    ZoneInfo("America/Sao_Paulo")).strftime("%d/%m/%Y %H:%M") for k in ("start","end"))
                result=pi.report(store._q,cfg,profile,opts)
                pages = max(1, (len(result["rows"])+49)//50)
                page = min(pages, max(1, request.form.get("page", 1, type=int)))
                audit("consulta_portas","Consulta passiva %s a %s UTC, %s"%(opts["start"],opts["end"],opts["direction"]))
                action = request.form.get("action")
                if action in ("csv", "csv_src", "csv_dst"):
                    side = {"csv_src":"src","csv_dst":"dst"}.get(action)
                    name = {"src":"ips-origem","dst":"ips-destino"}.get(side,"evidencias-portas")
                    return Response(pi.export(result, side),content_type="text/csv; charset=utf-8",
                                    headers={"Content-Disposition":f"attachment; filename=orbyflow-{name}.csv","Cache-Control":"no-store"})
        except ValueError as exc:
            error=str(exc)
        except Exception:
            app.logger.exception("Investigação de portas indisponível")
            error="Consulta indisponível; confira coleta F2 ou reduza a janela."
        return render_template("port_investigation.html", context=context, local_range=local_range,
                               page=page, pages=pages, service=service, sampling=sampling_label(cfg), classes=pi.ip_class.CHOICES,families=pi.ip_class.FAMILIES,form=form,result=result,error=error,labels=labels,names=names)

    @app.route("/seguranca-bgp")
    def bgp_security_page():
        checks, signals, listings, sources = [], [], [], []
        error = None
        try:
            checks = store._q("SELECT bucket_end,observed,signals,checked_at FROM orby_bgp_watch_checks ORDER BY bucket_end DESC LIMIT 10")
            signals = store._q("SELECT bucket_end,asn,customer,dst_ip,protocol,input_if,pps,mbps,remote_ips,records FROM orby_bgp_watch ORDER BY bucket_end DESC,mbps DESC LIMIT 100")
            listings = [(e,s,c,first,last,json.loads(d).get("bgp_customers",[])) for e,s,c,first,last,d in store._q(
                "SELECT entry,source_label,category,first_seen,last_seen,detail FROM orby_reputation_listings WHERE removed_at IS NULL AND JSON_EXTRACT(detail,'$.bgp_customers') IS NOT NULL ORDER BY last_seen DESC LIMIT 500")]
            sources = store._q("SELECT source,last_ok,status FROM orby_reputation_sources ORDER BY source")
        except Exception:
            app.logger.exception("Segurança BGP indisponível")
            error = "Confira instalação e serviços; ausência de dados não significa ausência de ameaças."
        from . import snmp_inventory as si
        try:
            names = si.bound_names(config.p.backups.parent)
        except (OSError, ValueError):
            names = {}
        return render_template("bgp_security.html", checks=checks, signals=signals, listings=listings, sources=sources, names=names, error=error)

    @app.route("/redes-bgp", methods=["GET", "POST"])
    def transit_networks():
        from ..transit_customers import (parse_customers, own_prefixes, validate_customers, report_query,
                                         parse_own_asns, validate_own_asns)
        from .db import utcnow
        from datetime import timezone
        cfg = config.bidir()
        profile = config.profile(cfg)
        own = own_prefixes(cfg, profile)
        if request.method == "POST":
            if request.form.get("action") == "own_asns":
                def apply_own():
                    new = parse_own_asns(request.form.get("own_asn_prefixes", ""))
                    validate_own_asns(new, own)
                    before = cfg.get("own_asn_prefixes", [])
                    cfg["own_asn_prefixes"] = new
                    config.save_bidir(cfg)
                    return {"antes": before, "depois": new}
                safe("asn_proprio_associado", apply_own, "Associação de ASNs salva. Mitigação e CGNAT inalterados.")
                return redirect(url_for("transit_networks"))
            def apply():
                new = parse_customers(request.form.get("customers", ""))
                validate_customers(new, own)
                before = cfg.get("transit_customers", [])
                cfg["transit_customers"] = new
                config.save_bidir(cfg)
                return {"antes": before, "depois": new}
            safe("clientes_bgp_salvos", apply, "Redes de trânsito salvas. Mitigação e CGNAT inalterados.")
            return redirect(url_for("transit_networks"))
        customers = cfg.get("transit_customers", [])
        groups = [{"name": "Rede própria", "asn": None, "cidrs": own}] + customers
        end = utcnow().replace(second=0, microsecond=0) - timedelta(minutes=3)
        data, error = {}, None
        requested = request.args.get("traffic") == "1"
        if requested:
            try:
                validate_customers(customers, own)
                sql, params = report_query(groups, cfg, end)
                for gid, direction, nbytes, packets, minutes in store._q(sql, params):
                    data[(gid, direction)] = (float(nbytes)*8/300/1e6, float(packets)/300, minutes)
            except Exception:
                app.logger.exception("Consulta de redes BGP falhou")
                error = "Consulta indisponível: verifique as bordas Huawei, a coleta F2 e o log do painel."
        begin = end - timedelta(minutes=5)
        # A F2 usa UTC sem tzinfo. Converter apenas para exibição no fuso do servidor.
        def local_label(dt):
            return dt.replace(tzinfo=timezone.utc).astimezone().strftime("%d/%m/%Y %H:%M %Z (%z)")
        return render_template("transit_networks.html", network_rows=groups, data=data, error=error,
                               requested=requested, begin=begin, end=end,
                               begin_local=local_label(begin), end_local=local_label(end),
                               own_asns=cfg.get("asns", []),
                               own_asn_text="\n".join("%s | %s" % (a["asn"], " ".join(a["cidrs"]))
                                                       for a in cfg.get("own_asn_prefixes", [])),
                               customer_text="\n".join("%s | %s | %s" % (c["name"], c["asn"], " ".join(c["cidrs"]))
                                                       for c in customers))

    @app.route("/grupos-asn", methods=["GET", "POST"])
    def asn_groups():
        from ..asn_groups import parse_members
        if request.method == "POST":
            f = request.form
            action = f.get("action", "salvar")
            gid = int(f.get("gid") or 0)
            if action == "excluir":
                def apply_del():
                    if not store.delete_asn_group(gid):
                        raise ValueError("grupo não encontrado")
                    store.sync_asn_groups()
                    return "grupo %d" % gid
                safe("grupo_asn_excluido", apply_del, "Grupo excluído.")
            else:
                def apply():
                    name = " ".join(f.get("name", "").split())
                    if not 2 <= len(name) <= 64 or name.lower() == "outros":
                        raise ValueError("nome do grupo entre 2 e 64 caracteres (e diferente de 'Outros')")
                    members = f.get("members", "")
                    if len(members) > 40000:
                        raise ValueError("lista de membros longa demais")
                    asns, cidrs = parse_members(members)
                    if not asns and not cidrs:
                        raise ValueError("informe ao menos um ASN ou bloco IP")
                    sort = int(f.get("sort") or 100)
                    if not 0 <= sort <= 9999:
                        raise ValueError("ordem entre 0 e 9999")
                    clean = " ".join([str(a) for a in asns] + cidrs)
                    try:
                        store.save_asn_group(gid, name, clean, sort, g.user["username"])
                    except Exception as exc:
                        if "Duplicate" in str(exc):
                            raise ValueError("já existe um grupo com esse nome") from None
                        raise
                    _, _, notes = store.sync_asn_groups()
                    for n in notes:
                        flash("Aviso: " + n)
                    return {"grupo": name, "asns": len(asns), "blocos": len(cidrs)}
                safe("grupo_asn_salvo", apply, "Grupo salvo. Os dashboards usam a nova lista em até 1 minuto.")
            return redirect(url_for("asn_groups"))
        return render_template("asn_groups.html", asn_list=store.asn_groups())

    @app.route("/investigar", methods=["GET", "POST"])
    def investigate():
        from datetime import timezone as dt_timezone
        from zoneinfo import ZoneInfo
        from .. import abuse_lookup as al
        from ..bidir_config import build_scopes
        f = request.form if request.method == "POST" else request.args
        form = {k: f.get(k, "") for k in ("ip", "time", "port", "protocol", "remote", "remote_port", "window", "email")}
        form["tz"] = f.get("tz") if f.get("tz") in TZ_CHOICES else "America/Sao_Paulo"
        tz = dt_timezone.utc if form["tz"] == "UTC" else ZoneInfo(form["tz"])
        results, history, error = [], None, None
        scope_notes = {}
        if form["ip"].strip() or form["email"].strip():
            try:
                cfg = config.bidir()
                scopes = build_scopes(cfg, config.profile(cfg))
                window = int(form["window"] or 10)
                if not 1 <= window <= 120:
                    raise ValueError("janela entre 1 e 120 minutos")
                if form["email"].strip():
                    queries = al.extract_reports(form["email"][:200000], scopes, tz, window)[:10]
                    if not queries:
                        raise ValueError("nenhum IP deste provedor com horário encontrado no texto. Confira se o IP "
                                         "denunciado está nos blocos da página Rede.")
                else:
                    ip = str(parse_ips(form["ip"])[0])
                    if form["time"].strip():
                        when = al.parse_time(form["time"], tz)
                        if when is None:
                            raise ValueError("horário não reconhecido (use 2026-10-30 14:05:00 ou 30/10/2026 14:05)")
                        opt = lambda k: int(form[k]) if form[k].strip() else None
                        queries = [al.Query(ip, when, window, opt("port"), form["protocol"] or None,
                                            str(parse_ips(form["remote"])[0]) if form["remote"].strip() else None,
                                            opt("remote_port"))]
                    else:
                        queries = []
                        scope = scopes.classify(ip)[0]
                        history = store.with_connection(lambda db: al.ip_history(db.cursor(), ip, scope, cfg["source"]))
                        history["pool"] = scopes.classify(ip)[1]
                        if scopes.classification_origin(ip) == "protected_fallback":
                            scope_notes[ip] = ("IP em prefixo protegido, porém sem papel dedicado, pool CGNAT "
                                               "ou infraestrutura cadastrado. Não atribuir titular ou assinante automaticamente.")
                for q in queries:
                    if q.protocol not in (None, "tcp", "udp", "icmp"):
                        raise ValueError("protocolo inválido")
                from ..customers import build_identifier
                radius_path = config.p.radius if config.p.radius.exists() else None

                def run_all(db):
                    ident = build_identifier(db, radius_path)
                    try:
                        return [(r, al.render_text(r, tz)) for r in
                                (al.identify_result(al.investigate(q, scopes, cfg["source"], db,
                                                                   str(config.p.nat_dir)), ident) for q in queries)]
                    finally:
                        if ident is not None and ident.radius is not None:
                            ident.radius.close()
                results = store.with_connection(run_all)
                for q in queries:
                    if scopes.classification_origin(q.ip) == "protected_fallback":
                        scope_notes[q.ip] = ("IP em prefixo protegido, porém sem papel dedicado, pool CGNAT "
                                            "ou infraestrutura cadastrado. Não atribuir titular ou assinante automaticamente.")
                audit("investigacao", "; ".join("%s %s porta %s" % (q.ip, q.when, q.port) for q in queries)
                      or "historico " + form["ip"].strip())
            except (ValueError, IndexError) as exc:
                error = str(exc)
        return render_template("investigate.html", form=form, results=results, history=history, error=error,
                               tz=tz, tz_choices=TZ_CHOICES, ts=al.fmt_ts, scope_notes=scope_notes)

    # ---------------------------------------------------------------- consultas rapidas: filtro salvo + IP + periodo
    @app.route("/analise/rapida", methods=["GET", "POST"])
    def quick_analysis_page():
        from datetime import datetime as dt, timedelta as td, timezone as dt_timezone
        from zoneinfo import ZoneInfo
        from .. import quick_analysis as qa, flow_query as fq
        from ..abuse_lookup import parse_time, fmt_ts
        from ..bidir_config import build_scopes
        data = request.form if request.method == "POST" else request.args
        saved = store.saved_filters()
        entries = qa.choices(saved)
        ident = data.get("filter", "p:trafego-origem")
        form = {
            "filter": ident,
            "ip": data.get("ip", ""),
            "period": data.get("period", "60"),
            "start": data.get("start", ""),
            "end": data.get("end", ""),
            "tz": data.get("tz", "America/Bahia"),
            "side": data.get("side", "any"),
            "limit": data.get("limit", "50"),
            "mode": data.get("mode", "auto"),
            "name": data.get("name", ""),
        }
        if form["tz"] not in TZ_CHOICES:
            form["tz"] = "America/Sao_Paulo"
        if form["period"] not in ("15", "60", "180", "360", "1440", "custom"):
            form["period"] = "60"
        tz = dt_timezone.utc if form["tz"] == "UTC" else ZoneInfo(form["tz"])
        result, error, chart, expr, selected = None, None, "", "", None
        try:
            selected = qa.selected(form["filter"], saved)
        except ValueError as exc:
            error = str(exc)
        if request.method == "POST" and selected is not None:
            try:
                action = data.get("action", "executar")
                if action not in ("executar", "favoritar", "exportar"):
                    raise ValueError("ação inválida")
                if action == "favoritar":
                    name = form["name"].strip()
                    if not 3 <= len(name) <= 80:
                        raise ValueError("nome do favorito deve ter entre 3 e 80 caracteres")
                    # Salvar o modelo (com {ip}) e não o IP consultado.
                    # Um filtro salvo sem parâmetro recebe o IP em tempo de consulta.
                    store.save_filter(name, selected["expr"], selected["description"][:300], g.user["username"])
                    audit("filtro_favorito", name)
                    flash("Filtro favorito salvo. Escolha-o na lista de consultas.")
                    saved = store.saved_filters()
                    entries = qa.choices(saved)
                else:
                    expr = qa.compile_for_ip(selected["expr"], form["ip"], form["side"])
                    limit = int(form["limit"])
                    if not 1 <= limit <= 500:
                        raise ValueError("quantidade entre 1 e 500")
                    if form["period"] == "custom":
                        start, end = parse_time(form["start"], tz), parse_time(form["end"], tz)
                        if not start or not end:
                            raise ValueError("início/fim inválido. Ex.: 2026-12-20 11:30:00")
                    else:
                        end = dt.now(dt_timezone.utc).replace(tzinfo=None, microsecond=0)
                        start = end - td(minutes=int(form["period"]))
                    cfg = config.bidir()
                    profile = config.profile(cfg)
                    mode = form["mode"] if form["mode"] in fq.MODES else selected["mode"]
                    mode = mode if mode in fq.MODES else "dstip"
                    result = fq.run(expr, start, end, mode, "bytes", limit,
                                    config.p.flow_root / cfg["source"],
                                    fq.macros(cfg, profile),
                                    lock_path=str(config.p.query_lock))
                    nat = None
                    if cfg.get("nat_socket"):
                        from ..a10_nat import lookup_many
                        nat = functools.partial(lookup_many, cfg["nat_socket"], timeout=5.0)
                    fq.annotate(result, build_scopes(cfg, profile),
                                {int(i): n for i, n in store.interfaces()}, geo=geo(), nat=nat)
                    chart = fq.svg_series(result.series)
                    audit("analise_rapida", "%s | %s | %s a %s" %
                          (selected["name"][:80], form["ip"], start, end))
                    if action == "exportar":
                        # Mesma consulta limitada e autenticada; evita CSV injection.
                        from io import StringIO
                        import csv
                        output = StringIO()
                        writer = csv.writer(output)
                        writer.writerow(result.columns)
                        for row in result.rows:
                            values = []
                            for col in result.columns:
                                cell = str(row.get(col, ""))
                                if cell[:1] in ("=", "+", "-", "@", chr(9), chr(13), chr(10)):
                                    cell = "'" + cell
                                values.append(cell)
                            writer.writerow(values)
                        return Response(chr(65279) + output.getvalue(), mimetype="text/csv; charset=utf-8",
                                        headers={"Content-Disposition":
                                                 "attachment; filename=orbyflow-consulta.csv"})
            except (ValueError, fq.QueryError) as exc:
                error = str(exc)
        return render_template("analysis_quick.html", form=form, choices=entries, selected=selected,
                               result=result, chart=chart, error=error, expr=expr,
                               human=fq.human, tz=tz, tz_choices=TZ_CHOICES, ts=fmt_ts)

    # ---------------------------------------------------------------- analise avancada (nfdump)
    @app.route("/analise", methods=["GET", "POST"])
    def analysis():
        from datetime import datetime as dt, timedelta as td, timezone as dt_timezone
        from zoneinfo import ZoneInfo
        from .. import flow_query as fq
        from ..analysis_catalog import SERVICES as SERVICE_CATALOG
        from ..abuse_lookup import fmt_ts, parse_time
        from ..bidir_config import build_scopes
        from . import analysis_views as av
        f = request.form if request.method == "POST" else request.args
        # Consultar qualquer IPv4 público observado no Huawei, sem depender
        # da classificação local dedicated / CGNAT. Não consulta o NAT A10.
        from .. import partner_cgnat_evidence as pe
        now_utc = dt.now(dt_timezone.utc).replace(tzinfo=None, second=0, microsecond=0)
        report_end = now_utc - td(minutes=3)
        report_form = {
            "ip": "", "direction": "out", "protocol": "tcp",
            "start": (report_end - td(minutes=15)).strftime("%Y-%m-%dT%H:%M"),
            "end": report_end.strftime("%Y-%m-%dT%H:%M"),
            "public_port": "", "remote_ip": "", "remote_port": "",
            "mode": "flows",
        }
        if request.method == "GET":
            # O link de um incidente apenas prepara o formulário.
            for key in ("ip", "direction", "protocol", "start", "end", "public_port", "remote_ip", "remote_port"):
                raw = request.args.get("report_" + key)
                if raw is not None:
                    report_form[key] = str(raw)[:80]
        else:
            for key in report_form:
                field = "report_" + key
                if field in request.form:
                    report_form[key] = str(request.form[field])[:90]
        report_result, report_error = None, None
        report_action = f.get("action", "")
        if request.method == "POST" and report_action in ("public_report", "public_report_csv", "public_report_detail_csv"):
            # A consulta usa somente NetStream do Huawei. Os operadores
            # já autenticados na Análise Avançada podem utilizá-la sem
            # pertencer à allowlist reservada às consultas privadas NAT.
            try:
                opts = pe.parse(report_form, now=now_utc)
                if opts["mode"] != "flows":
                    raise ValueError("modo de relatório inválido")
                cfg = config.bidir()
                if cfg["source"] != "huawei":
                    raise ValueError("relatório disponível para coleta Huawei NetStream")
                raw_report = pe.report(
                    opts, config.p.flow_root / cfg["source"],
                    lock_path=str(config.p.query_lock))
                report_result = pe.compact_report(raw_report)
                audit("consulta_ip_porta_huawei",
                      "sentido=%s proto=%s janela=%s" %
                      (opts["direction"], opts["protocol"],
                       opts["end"] - opts["start"]))
                if report_action == "public_report_detail_csv":
                    name = "orbyflow-evidencias-%s-%s.csv" % (opts["protocol"], opts["direction"])
                    return Response(
                        pe.export_csv(raw_report),
                        content_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=" + name,
                                 "Cache-Control": "no-store"})
                if report_action == "public_report_csv":
                    name = "orbyflow-portas-%s-%s.csv" % (
                        opts["protocol"], opts["direction"])
                    return Response(
                        pe.export_compact_csv(report_result),
                        content_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=" + name,
                                 "Cache-Control": "no-store"})
            except (ValueError, fq.QueryError) as exc:
                report_error = str(exc)
            except Exception:
                app.logger.exception("Relatório IP/porta Huawei indisponível")
                report_error = "Relatório indisponível; reduza a janela ou confira os arquivos NetStream."
        # Auditoria experimental opt-in: 4 blocos de 6h sem sobreposicao.
        # GET explicito no painel ja existente, somente snapshots MariaDB.
        soc_outbound_requested = (request.method == "GET"
                                  and request.args.get("soc_outbound") == "1")
        soc_outbound, soc_outbound_error = None, None
        soc_outbound_ip = str(request.args.get("soc_outbound_ip", ""))[:45]
        soc_outbound_end = str(request.args.get("soc_outbound_end", ""))[:32]
        if soc_outbound_requested:
            try:
                from .. import soc_outbound_calibration as soc_out
                scope_map = None
                scope_warning = False
                try:
                    cfg_soc = config.bidir()
                    scope_map = build_scopes(cfg_soc, config.profile(cfg_soc))
                except (ValueError, OSError, KeyError):
                    scope_warning = True
                requested_end = (soc_out._parse_end(soc_outbound_end)
                                 if soc_outbound_end.strip() else None)
                soc_outbound = store.with_connection(
                    lambda db: soc_out.audit(db.cursor(), end=requested_end,
                                             ip_filter=soc_outbound_ip,
                                             classifier=scope_map))
                if scope_warning:
                    soc_outbound["warnings"].insert(
                        0, "Perfil de enderecamento indisponivel: nao atribuir IP a cliente.")
            except (ValueError, RuntimeError) as exc:
                soc_outbound_error = str(exc)
            except Exception:
                app.logger.exception("Auditoria experimental de saida indisponivel")
                soc_outbound_error = (
                    "Auditoria indisponivel: verificar snapshots e permissoes MariaDB.")
        saved = store.saved_filters()
        asn_options = getattr(store, "asn_groups", lambda: [])() or []
        views = getattr(store, "analysis_views", lambda username: [])(g.user["username"])
        form = {k: f.get(k, "") for k in ("expr", "start", "end", "name", "description", "view_name", "view_id")}
        builder = {k: f.get(k, "") for k in ("ui_scope", "ui_src", "ui_dst", "ui_proto",
                   "ui_sports", "ui_dports", "ui_flags", "ui_inif", "ui_outif", "ui_bytes_min",
                   "ui_packets_min", "ui_bytes_max", "ui_packets_max", "ui_duration_min",
                   "ui_src_asn", "ui_dst_asn", "ui_icmp_type", "ui_icmp_code",
                   "ui_join", "ui_negate", "ui_asn_group", "ui_group_side",
                   "ui_country", "ui_country_side", "ui_service", "ui_service_side")}
        form["mode"] = f.get("mode") if f.get("mode") in fq.MODES else "dstip"
        form["order"] = f.get("order") if f.get("order") in fq.ORDERS else "bytes"
        form["limit"] = f.get("limit") or "20"
        form["period"] = f.get("period") if f.get("period") in ("15", "60", "180", "360", "1440", "custom") else "60"
        form["tz"] = f.get("tz") if f.get("tz") in TZ_CHOICES else "America/Sao_Paulo"
        # Links do Grafana apenas preenchem o formulário. Toda consulta exige
        # clique explícito em Executar, respeitando sessão, auditoria e limites.
        prefill_error = None
        if request.method == "GET" and not f.get("f"):
            from .analysis_links import prefill
            try:
                form.update(prefill(request.args))
            except ValueError as exc:
                prefill_error = str(exc)
        selected_view = None
        if request.method == "GET" and f.get("v"):
            # Presets persistentes são privados ao usuário autenticado.
            selected_view = next((x for x in views if str(x["id"]) == f.get("v")), None)
            try:
                form.update(av.view_to_form(selected_view))
                form["view_name"] = selected_view["name"]
                form["view_id"] = str(selected_view["id"])
            except ValueError as exc:
                prefill_error = str(exc)
        tz = dt_timezone.utc if form["tz"] == "UTC" else ZoneInfo(form["tz"])
        if f.get("f"):
            chosen = next((x for x in saved if str(x["id"]) == f.get("f")), None)
            if chosen:
                form["expr"] = chosen["expr"]
        result, error, chart = None, prefill_error, ""
        snapshot_at, snapshot_note = None, ""
        # GET do favorito mostra a fotografia anterior sem consultar o nfdump.
        # Uma visualização antiga ainda sem fotografia exige Executar + Salvar.
        if request.method == "GET" and selected_view:
            raw_snapshot = store.analysis_view_snapshot(g.user["username"], selected_view["id"])
            if raw_snapshot:
                try:
                    result, snapshot_at = av.restore_snapshot(
                        raw_snapshot, expected_signature=av.signature(form))
                    chart = fq.svg_series(
                        result.series,
                        links=av.slice_links(result.series, form, url_for("analysis")))
                except ValueError as exc:
                    snapshot_note = "Resultado salvo indisponível: " + str(exc)
            else:
                snapshot_note = ("Esta visualização ainda não tem resultado salvo. "
                                 "Clique em Executar e depois salve-a novamente.")
        action = f.get("action", "")
        if request.method == "POST" and action == "salvar":
            def apply():
                name = form["name"].strip()
                if not 3 <= len(name) <= 80:
                    raise ValueError("nome do filtro entre 3 e 80 caracteres")
                if not form["expr"].strip() or len(form["expr"]) > fq.MAX_EXPR:
                    raise ValueError("filtro vazio ou longo demais")
                store.save_filter(name, form["expr"].strip(), form["description"].strip()[:300], g.user["username"])
                return {"nome": name, "filtro": form["expr"].strip()}
            safe("filtro_salvo", apply, "Filtro salvo.")
            saved = store.saved_filters()
        elif request.method == "POST" and action == "salvar_visao":
            def save_view():
                fields = av.validate_view(form, TZ_CHOICES)
                cfg = config.bidir()
                fq.expand(fields[1], fq.macros(cfg, config.profile(cfg)))
                key = av.signature(form)
                raw = store.recent_analysis(g.user["username"], key)
                if raw:
                    try:
                        av.restore_snapshot(raw, expected_signature=key, max_age=av.RECENT_MAX_AGE)
                    except ValueError:
                        raw = None
                store.save_analysis_view(g.user["username"], *fields, snapshot_json=raw)
                if raw is None:
                    flash("Sem resultado anterior compatível. Execute a consulta e salve novamente "
                          "para guardar a tabela e o gráfico.")
                return {"nome": fields[0], "modo": fields[2], "periodo": fields[5],
                        "historico": bool(raw)}
            safe("analise_visualizacao_salva", save_view, "Visualização pessoal salva.")
            views = store.analysis_views(g.user["username"])
        elif request.method == "POST" and action == "excluir_visao":
            def delete_view():
                raw = str(f.get("vid", ""))
                if not raw.isascii() or not raw.isdecimal():
                    raise ValueError("ID da visualização inválido")
                store.delete_analysis_view(g.user["username"], int(raw))
                return "visualização %s" % raw
            safe("analise_visualizacao_excluida", delete_view, "Visualização excluída.")
            return redirect(url_for("analysis"))
        elif request.method == "POST" and action == "montar":
            try:
                from ..filter_builder import compose
                form["expr"] = compose(f, form["expr"], asn_options)
            except ValueError as exc:
                error = str(exc)
        elif request.method == "POST" and action == "excluir":
            def apply_del():
                if not store.delete_filter(int(f.get("fid", "0"))):
                    raise ValueError("só filtros criados por usuários podem ser excluídos")
                return "filtro %s" % f.get("fid")
            safe("filtro_excluido", apply_del, "Filtro excluído.")
            return redirect(url_for("analysis"))
        elif form["expr"].strip() and (request.method == "POST" or ((f.get("run") and not form.get("drilldown")) and not f.get("v"))):
            try:
                cfg = config.bidir()
                profile = config.profile(cfg)
                if form["period"] == "custom":
                    start, end = parse_time(form["start"], tz), parse_time(form["end"], tz)
                    if not start or not end:
                        raise fq.QueryError("início/fim com formato inválido (ex.: 2026-11-01 10:00)")
                else:
                    end = dt.now(dt_timezone.utc).replace(tzinfo=None, microsecond=0)
                    start = end - td(minutes=int(form["period"]))
                # País: quando a GeoDB nfdump não foi gerada, reutilizar a
                # base MaxMind já presente no painel. O top-500 é PARCIAL
                # e o resultado explicita essa limitação, sem fingir total.
                country_mode = form["mode"] in ("srcgeo", "dstgeo")
                native_geodb = os.environ.get("ORBYMON_NFDUMP_GEODB") or os.environ.get("NFGEODB")
                maxmind_fallback = country_mode and not (
                    native_geodb and os.path.isfile(native_geodb)
                    and os.access(native_geodb, os.R_OK))
                query_mode = ("srcip" if form["mode"] == "srcgeo" else "dstip") if maxmind_fallback else form["mode"]
                query_limit = 500 if maxmind_fallback else int(form["limit"])
                result = fq.run(form["expr"], start, end, query_mode, form["order"], query_limit,
                                config.p.flow_root / cfg["source"], fq.macros(cfg, profile),
                                lock_path=str(config.p.query_lock))
                if maxmind_fallback:
                    fq.rank_countries_maxmind(result, geo(), form["mode"],
                                              int(form["limit"]), form["order"])
                nat = None
                if cfg.get("nat_socket"):
                    from ..a10_nat import lookup_many
                    nat = functools.partial(lookup_many, cfg["nat_socket"], timeout=5.0)
                fq.annotate(result, build_scopes(cfg, profile), {int(i): n for i, n in store.interfaces()},
                            geo=geo(), nat=nat)
                chart = fq.svg_series(result.series, links=av.slice_links(result.series, form, url_for("analysis")))
                # Captura a última consulta explicitamente executada. O
                # histórico anterior continua estático até nova execução.
                if request.method == "POST" and action in ("", "executar"):
                    try:
                        raw = av.snapshot_result(result, form)
                        store.save_recent_analysis(g.user["username"], av.signature(form), raw)
                        vid = str(form.get("view_id") or "")
                        if vid.isascii() and vid.isdecimal():
                            current = next((v for v in views if str(v["id"]) == vid), None)
                            if current and av.signature(av.view_to_form(current)) == av.signature(form):
                                store.update_analysis_view_snapshot(g.user["username"], int(vid), raw)
                    except Exception as exc:
                        app.logger.warning("Histórico da Análise Avançada indisponível: %s", exc)
                        result.notes.append("Não foi possível guardar o histórico da visualização.")
                audit("analise", "%s | %s | %s a %s" % (form["mode"], form["expr"][:500], start, end))
            except (fq.QueryError, ValueError) as exc:
                error = str(exc)
        macro_names = ["@rede", "@src_rede", "@dst_rede", "@pools", "@src_pools", "@dst_pools",
                       "@assinantes", "@src_assinantes", "@dst_assinantes", "@infra"]
        return render_template("analysis.html", form=form, result=result, error=error, chart=chart, saved=saved,
                               modes=fq.MODES, orders=fq.ORDERS, tz=tz, tz_choices=TZ_CHOICES, ts=fmt_ts,
                               human=fq.human, macro_names=macro_names, builder=builder,
                               asn_options=asn_options, service_catalog=SERVICE_CATALOG,
                               views=views, snapshot_at=snapshot_at,
                               snapshot_note=snapshot_note,
                               report_form=report_form, report_result=report_result,
                               report_error=report_error,
                               soc_outbound_requested=soc_outbound_requested,
                               soc_outbound=soc_outbound,
                               soc_outbound_error=soc_outbound_error,
                               soc_outbound_ip=soc_outbound_ip,
                               soc_outbound_end=soc_outbound_end)

    # ---------------------------------------------------------------- alarmes por filtro
    @app.route("/alarmes")
    def alarms():
        from .. import filter_rules as fr
        from .. import flow_query as fq
        rules = store.filter_rules()
        for r in rules:
            r["desc"] = fr.describe(r["definition"]) if r["definition"].get("conditions") else ""
        return render_template("alarms.html", rules=rules, incidents=store.filter_incidents(limit=30),
                               human=fq.human, aggs=fr.AGGS)

    @app.route("/alarmes/<int:rid>/alternar", methods=["POST"])
    def alarm_toggle(rid):
        rule = next((r for r in store.filter_rules() if r["id"] == rid), None)
        if not rule:
            abort(404)
        store.set_filter_rule_enabled(rid, not rule["enabled"])
        audit("alarme_" + ("desligado" if rule["enabled"] else "ligado"), rule["name"])
        flash("Alarme %s: %s." % ("desligado" if rule["enabled"] else "ligado", rule["name"]))
        return redirect(url_for("alarms"))

    @app.route("/alarmes/nova", methods=["GET", "POST"], defaults={"rid": 0})
    @app.route("/alarmes/<int:rid>", methods=["GET", "POST"])
    def alarm_edit(rid):
        from datetime import datetime as dt, timezone as dt_timezone
        from .. import filter_rules as fr
        from .. import flow_query as fq
        rule = store.filter_rule(rid) if rid else None
        if rid and not rule:
            abort(404)
        f = request.form
        saved = store.saved_filters()
        if request.method == "POST":
            conds = []
            for i in range(4):
                if f.get("c%d_value" % i, "").strip():
                    conds.append({"metric": f.get("c%d_metric" % i), "op": f.get("c%d_op" % i),
                                  "value": f.get("c%d_value" % i).replace(",", "."),
                                  "window": f.get("c%d_window" % i) or 15})
            definition = {"logic": f.get("logic"), "conditions": conds, "consecutive": f.get("consecutive") or 1,
                          "resolve_after": f.get("resolve_after") or 5,
                          "report": {"agg": f.get("agg"), "top": f.get("top") or 5}, "notify": f.get("notify") == "1",
                          "retention_days": f.get("retention_days") or 7, "per": f.get("per") or "total"}
            form_rule = {"id": rid, "name": f.get("name", ""), "enabled": f.get("enabled") == "1",
                         "severity": f.get("severity", "high"), "direction": f.get("direction", "in"),
                         "expr": f.get("expr", ""), "definition": definition, "builtin": rule["builtin"] if rule else 0}
        else:
            form_rule = rule or {"id": 0, "name": "", "enabled": False, "severity": "high", "direction": "in",
                                 "expr": next((x["expr"] for x in saved if str(x["id"]) == request.args.get("f")), ""),
                                 "definition": {"logic": "and", "conditions": [{"metric": "mbps", "op": "gt", "value": 100}],
                                                "consecutive": 2, "resolve_after": 5,
                                                "report": {"agg": "dstip", "top": 5}, "notify": True,
                                                "retention_days": 7, "per": "dstip"}, "builtin": 0}
        action = f.get("action", "")
        simulation, chart, error = None, "", None
        if request.method == "POST":
            if action == "usar_filtro":
                chosen = next((x for x in saved if str(x["id"]) == f.get("saved_id")), None)
                if chosen:
                    form_rule["expr"] = chosen["expr"]
            elif action == "excluir" and rid:
                store.delete_filter_rule(rid)
                audit("alarme_excluido", rule["name"])
                flash("Alarme excluído.")
                return redirect(url_for("alarms"))
            elif action == "ligar" and rid:
                store.set_filter_rule_enabled(rid, not rule["enabled"])
                audit("alarme_" + ("desligado" if rule["enabled"] else "ligado"), rule["name"])
                flash("Alarme %s." % ("desligado" if rule["enabled"] else "ligado"))
                return redirect(url_for("alarm_edit", rid=rid))
            else:
                try:
                    cfg = config.bidir()
                    table = fq.macros(cfg, config.profile(cfg))
                    name, expr, definition = fr.validate(form_rule["name"], form_rule["expr"], definition,
                                                         form_rule["severity"], form_rule["direction"], table)
                    form_rule.update(name=name, expr=expr, definition=definition)
                    if action == "testar":
                        now = dt.now(dt_timezone.utc).replace(tzinfo=None, microsecond=0)
                        minutes = min(120, max(5, int(f.get("test_minutes") or 30)))
                        usual_fn = (lambda m, days: store.filter_rule_usual(rid, m, days)) if rid else None
                        simulation = fr.simulate(config.p.flow_root / cfg["source"], expr, definition, table, now,
                                                 minutes, usual_fn=usual_fn, direction=form_rule["direction"],
                                                 cfg=cfg)
                        key = {"mbps": "bps"}.get(definition["conditions"][0]["metric"],
                                                  definition["conditions"][0]["metric"])
                        chart = fq.svg_series(simulation, key, marks=[p["matched"] for p in simulation])
                    else:
                        new_id = store.save_filter_rule(rid, name, form_rule["enabled"], form_rule["severity"],
                                                        form_rule["direction"], expr, definition, g.user["username"])
                        audit("alarme_salvo", json.dumps({"nome": name, "filtro": expr, "regra": definition,
                                                          "ligado": form_rule["enabled"]}, ensure_ascii=False))
                        flash("Alarme salvo. %s" % ("Avaliado a cada minuto." if form_rule["enabled"]
                                                    else "Está desligado: ligue quando o teste estiver bom."))
                        return redirect(url_for("alarm_edit", rid=new_id))
                except (fr.RuleError, fq.QueryError, ValueError) as exc:
                    error = str(exc)
                except Exception as exc:                       # ex.: nome repetido
                    error = "não foi possível salvar: %s" % str(exc)[:200]
        history, incidents, hist_chart = [], [], ""
        if rid:
            history = store.filter_rule_samples(rid, 6)
            incidents = store.filter_incidents(rid, 20)
            d0 = form_rule["definition"]["conditions"][0]["metric"] if form_rule["definition"]["conditions"] else "mbps"
            hist_chart = fq.svg_series(history, {"mbps": "bps"}.get(d0, d0), marks=[h["matched"] for h in history])
        return render_template("alarm_edit.html", rule=form_rule, saved=saved, simulation=simulation, chart=chart,
                               error=error, history=history, hist_chart=hist_chart, incidents=incidents,
                               metrics=fr.METRICS, ops=fr.OPS, aggs=fr.AGGS, human=fq.human,
                               describe=fr.describe)

    # ---------------------------------------------------------------- clientes e RADIUS
    @app.route("/clientes", methods=["GET", "POST"])
    def customers_page():
        from zoneinfo import ZoneInfo
        from .. import customers as cu
        from ..abuse_lookup import fmt_ts, parse_time
        f = request.form
        current = config.radius()
        edit = None
        lookup = None
        form_source = None
        if request.method == "POST":
            action = f.get("action", "")
            try:
                if action == "modelo":
                    preset = f.get("preset", "")
                    form_source = dict({k: "" for k in cu.RADIUS_KEYS}, RADIUS_TZ=current.get("RADIUS_TZ", ""),
                                       **cu.apply_preset(preset, f.get("base_url", "")))
                    flash("Modelo %s aplicado ao formulário (ainda não salvo). %s Cole o token em “Cabeçalhos”, "
                          "use Testar e depois Salvar." % (cu.PRESETS[preset]["nome"], cu.PRESETS[preset]["ajuda"]))
                    raise _Rendered()
                if action in ("radius", "testar_fonte"):
                    values = {k: f.get(k, "").strip() for k in cu.RADIUS_KEYS}
                    values["RADIUS_SQL_B64"] = cu.b64e(f.get("sql_text", "").strip())
                    values["RADIUS_HTTP_BODY_B64"] = cu.b64e(f.get("http_body", "").strip())
                    values["RADIUS_HTTP_HEADERS_B64"] = cu.b64e(f.get("http_headers", "").strip())
                    values["RADIUS_HTTP_PUBLIC_HEADERS_B64"] = cu.b64e(f.get("http_public_headers", "").strip())
                    values["RADIUS_HTTP_INSECURE"] = "1" if f.get("RADIUS_HTTP_INSECURE") == "1" else ""
                    for secret in cu.SECRET_KEYS:                     # vazio = manter o atual
                        if not values[secret]:
                            values[secret] = current.get(secret, "")
                    clean = cu.validate_radius(values)
                    for secret in cu.SECRET_KEYS:
                        clean[secret] = values[secret] if clean["RADIUS_MODE"] else ""
                    if action == "testar_fonte":
                        tz = ZoneInfo(clean["RADIUS_TZ"] or "America/Sao_Paulo")
                        ip = str(parse_ips(f.get("test_ip", ""))[0])
                        when = parse_time(f.get("test_when", ""), tz) if f.get("test_when", "").strip() else dt_now_utc()
                        if when is None:
                            raise ValueError("horário não reconhecido (use 2026-10-30 14:05)")
                        src = cu.Radius(clean)
                        lookup = {"ip": ip, "when": fmt_ts(when, tz), "customer": None, "sessions": [], "error": "",
                                  "raw": "", "test": True}
                        try:
                            lookup["sessions"] = [dict(x, inicio=fmt_ts(x["inicio"], tz), fim=fmt_ts(x["fim"], tz))
                                                  for x in src.sessions(ip, when)]
                        except cu.RadiusError as exc:
                            lookup["error"] = str(exc)
                        finally:
                            lookup["raw"] = src.last_raw
                            src.close()
                        audit("identificacao_teste", "%s %s %s" % (clean["RADIUS_MODE"], ip, lookup["when"]))
                        form_source = clean
                    else:
                        config.save_radius(clean)
                        where = (clean["RADIUS_HTTP_URL"].split("?")[0] if clean["RADIUS_MODE"] == "http" else
                                 "%s@%s:%s/%s" % (clean["RADIUS_DB_USER"], clean["RADIUS_DB_HOST"], clean["RADIUS_DB_PORT"],
                                                  clean["RADIUS_DB_NAME"]))
                        audit("identificacao_salva", "%s %s" % (clean["RADIUS_MODE"], where) if clean["RADIUS_MODE"]
                              else "desativada")
                        flash("Identificação salva. Os avisos passam a usar na próxima execução.")
                        return redirect(url_for("customers_page"))
                if action == "excluir":
                    cid = int(f.get("id", 0))
                    item = next((c for c in store.customers() or [] if c["id"] == cid), None)
                    if item and store.delete_customer(cid):
                        audit("cliente_excluido", item["name"])
                        flash("Cliente removido.")
                    return redirect(url_for("customers_page"))
                if action == "consultar":
                    tz = ZoneInfo(current.get("RADIUS_TZ") or "America/Sao_Paulo")
                    ip = str(parse_ips(f.get("ip", ""))[0])
                    when = parse_time(f.get("when", ""), tz) if f.get("when", "").strip() else \
                        dt_now_utc()
                    if when is None:
                        raise ValueError("horário não reconhecido (use 2026-10-30 14:05)")
                    lookup = {"ip": ip, "when": fmt_ts(when, tz), "customer": None, "sessions": [], "error": ""}
                    lookup["customer"] = store.with_connection(lambda db: cu.load_index(db.cursor()).lookup(ip))
                    radius = cu.Radius(current)
                    if radius.enabled:
                        try:
                            lookup["sessions"] = [dict(x, inicio=fmt_ts(x["inicio"], tz), fim=fmt_ts(x["fim"], tz))
                                                  for x in radius.sessions(ip, when)]
                        except cu.RadiusError as exc:
                            lookup["error"] = str(exc)
                        finally:
                            radius.close()
                    audit("cliente_consulta", "%s %s" % (ip, lookup["when"]))
                else:
                    cid = int(f.get("id") or 0)
                    c = cu.validate_customer(f.get("name"), f.get("code"), f.get("prefixes"), f.get("contact"),
                                             f.get("note"))
                    try:
                        store.save_customer(cid, c, g.user["username"])
                    except Exception as exc:
                        if "Duplicate" in str(exc) or "1062" in str(exc):
                            raise cu.CustomerError("já existe cliente com esse nome")
                        raise
                    audit("cliente_salvo", "%s: %s" % (c["name"], " ".join(c["prefixes"])))
                    flash("Cliente salvo.")
                    return redirect(url_for("customers_page"))
            except _Rendered:
                pass
            except (cu.CustomerError, ValueError, IndexError) as exc:
                flash("Não salvo: %s" % exc)
                if f.get("action") == "salvar":
                    edit = {k: f.get(k, "") for k in ("id", "name", "code", "prefixes", "contact", "note")}
        items = store.customers()
        if edit is None and request.args.get("edit"):
            got = next((c for c in items or [] if str(c["id"]) == request.args.get("edit")), None)
            if got:
                edit = dict(got, prefixes="\n".join(got["prefixes"]))
        shown = dict(current, RADIUS_MODE=cu._mode(current)) if form_source is None else form_source
        if form_source is None and request.method == "POST" and f.get("action") in ("radius", "testar_fonte", "modelo"):
            shown = {k: f.get(k, "") for k in cu.RADIUS_KEYS}             # erro de validacao: mantem o digitado
            shown.update(RADIUS_SQL_B64=cu.b64e(f.get("sql_text", "")), RADIUS_HTTP_BODY_B64=cu.b64e(f.get("http_body", "")),
                         RADIUS_HTTP_PUBLIC_HEADERS_B64=cu.b64e(f.get("http_public_headers", "")))
        radius_view = {k: shown.get(k, "") for k in cu.RADIUS_KEYS if k not in cu.SECRET_KEYS}
        radius_view.update(sql_text=cu.b64d(shown.get("RADIUS_SQL_B64", "")),
                           http_body=cu.b64d(shown.get("RADIUS_HTTP_BODY_B64", "")),
                           http_public_headers=cu.b64d(shown.get("RADIUS_HTTP_PUBLIC_HEADERS_B64", "")))
        return render_template("customers.html", items=items or [], installed=items is not None, edit=edit or {},
                               radius=radius_view, has_password=bool(current.get("RADIUS_DB_PASSWORD")),
                               has_headers=bool(cu.b64d(current.get("RADIUS_HTTP_HEADERS_B64", ""))),
                               modes=cu.MODES, presets=cu.PRESETS, lookup=lookup, tz_choices=TZ_CHOICES)

    # ---------------------------------------------------------------- ferramentas
    @app.route("/ferramentas", methods=["GET", "POST"])
    def tools_page():
        from .. import tools as tl
        f = request.form if request.method == "POST" else request.args
        form = {"tool": f.get("tool", "rdap"), "q": f.get("q", "").strip()[:255], "rtype": f.get("rtype", "A")}
        result, error = None, None
        if form["q"]:
            try:
                tool = form["tool"]
                if tool == "rdap":
                    result = tl.rdap_ip(form["q"])
                elif tool == "asn":
                    result = tl.asn_info(form["q"])
                elif tool == "asn_busca":
                    result = tl.asn_search(form["q"])
                elif tool == "dns":
                    result = tl.dns(form["q"], form["rtype"])
                elif tool == "ping":
                    result = tl.ping(form["q"])
                elif tool == "traceroute":
                    result = tl.traceroute(form["q"])
                else:
                    raise tl.ToolError("ferramenta desconhecida")
                audit("ferramenta", "%s %s" % (tool, form["q"]))
            except tl.ToolError as exc:
                error = str(exc)
            except Exception as exc:                        # rede, RDAP fora do ar, JSON inesperado
                error = "consulta falhou: %s" % (str(exc)[:200] or type(exc).__name__)
        return render_template("tools.html", form=form, result=result, error=error, dns_types=tl.DNS_TYPES)

    # ---------------------------------------------------------------- mitigacao (blackhole)
    @app.route("/mitigacao", methods=["GET", "POST"])
    def mitigation_page():
        from .. import mitigation as mt
        from ..bidir_config import build_scopes
        try:
            cfg = config.mitigation()
            cfg_error = None
        except (ValueError, OSError) as exc:
            cfg, cfg_error = mt.validate({}), str(exc)
        if request.method == "POST":
            f = request.form
            action = f.get("action", "")
            try:
                if action == "configurar":
                    new = copy.deepcopy(cfg)
                    mode = f.get("mode", "simulate")
                    new["mode"] = mode
                    new["bgp"].update(enabled=f.get("bgp_enabled") == "1", next_hop=f.get("next_hop", "").strip(),
                                      next_hop_v6=f.get("next_hop_v6", "").strip(), no_export=f.get("no_export") == "1",
                                      communities=[c.strip() for c in f.get("communities", "").split(",") if c.strip()])
                    new["trigger"].update(min_severity=f.get("min_severity", "critical"),
                                          min_mbps=float(f.get("min_mbps", "0").replace(",", ".") or 0),
                                          min_pps=float(f.get("min_pps", "0").replace(",", ".") or 0),
                                          scopes=f.getlist("scopes") or ["dedicated"],
                                          rules=[r for r in f.getlist("rules") if r])
                    for k in ("duration_min", "release_after_min", "approval_timeout_min", "max_active"):
                        new[k] = int(f.get(k) or cfg[k])
                    new["allow_cgnat_pool"] = f.get("allow_cgnat_pool") == "1"
                    new["notify"] = f.get("notify") == "1"
                    new["protected"] = [x for x in re.split(r"[\s,]+", f.get("protected", "")) if x]
                    if mode in ("manual", "auto") and not new["bgp"]["enabled"]:
                        raise mt.MitigationError("ligue o BGP (depois de validar a sessão) antes do modo %s" % mt.MODES[mode])
                    if mode == "auto" and cfg["mode"] != "auto" and f.get("confirm_auto") != "1":
                        raise mt.MitigationError("confirme que a calibração e a linha de base estão estáveis para o modo automático")
                    saved = config.save_mitigation(new)
                    audit("mitigacao_config", json.dumps({"modo": saved["mode"], "bgp": saved["bgp"]["enabled"],
                                                          "gatilho": saved["trigger"], "max": saved["max_active"]},
                                                         ensure_ascii=False))
                    flash("Mitigação: modo %s." % mt.MODES[saved["mode"]])
                elif action in ("aprovar", "rejeitar", "retirar"):
                    mid = int(f.get("id", 0))
                    frm, to = {"aprovar": ("proposed", "approved"), "rejeitar": ("proposed", "rejected"),
                               "retirar": ("active", "withdrawing")}[action]
                    item = next((m for m in store.mitigations(500) or [] if m["id"] == mid), None)
                    if action == "aprovar" and item:
                        bidir = config.bidir()
                        ok, why = mt.eligible(item["ip"], cfg, bidir, build_scopes(bidir, config.profile(bidir)))
                        if not ok:
                            raise mt.MitigationError(why)
                    if not item or not store.mitigation_decide(mid, frm, to, g.user["username"]):
                        if action == "retirar" and item and item["status"] == "simulated":
                            store.mitigation_decide(mid, "simulated", "ended", g.user["username"])
                        else:
                            raise mt.MitigationError("o pedido mudou de estado; recarregue a página")
                    audit("mitigacao_" + action, "%s (#%d)" % (item["ip"], mid))
                    flash({"aprovar": "Aprovado: será anunciado em até 30 s.", "rejeitar": "Rejeitado.",
                           "retirar": "Retirada pedida: sai em até 30 s."}[action])
                elif action in ("bloquear", "testar"):
                    bidir = config.bidir()
                    ip = str(parse_ips(f.get("ip", ""))[0])
                    scopes = build_scopes(bidir, config.profile(bidir))
                    if scopes.classify(ip)[0] == "external":
                        raise mt.MitigationError("o IP precisa estar nos blocos do provedor")
                    dur = int(f.get("duration") or 30)
                    if action == "testar":
                        if not cfg["bgp"]["enabled"]:
                            raise mt.MitigationError("ligue o BGP para o teste de validação")
                        if not 2 <= dur <= 30:
                            raise mt.MitigationError("teste de 2 a 30 minutos")
                        status, origin = "approved", "test"
                    else:
                        ok, why = mt.eligible(ip, cfg, bidir, scopes)
                        if not ok:
                            raise mt.MitigationError(why)
                        if not 5 <= dur <= 1440:
                            raise mt.MitigationError("duração de 5 a 1440 minutos")
                        status = "simulated" if cfg["mode"] in ("simulate", "off") or not cfg["bgp"]["enabled"] else "approved"
                        origin = "manual"
                    reason = (f.get("reason", "").strip() or ("teste de validação (no-advertise)" if origin == "test"
                                                               else "bloqueio manual"))[:300]
                    store.mitigation_create(ip, mt.prefix_of(ip), status, origin, reason, dur, g.user["username"])
                    audit("mitigacao_" + action, "%s %d min: %s" % (ip, dur, reason))
                    flash("%s %s por %d min%s." % ("Teste de anúncio de" if origin == "test" else "Bloqueio de", ip, dur,
                                                   " (simulado: nada será anunciado)" if status == "simulated" else
                                                   ": anúncio em até 30 s"))
                return redirect(url_for("mitigation_page"))
            except (mt.MitigationError, ValueError, IndexError) as exc:
                flash("Não aplicado: %s" % exc)
                return redirect(url_for("mitigation_page"))
        rule_names = [r["name"] for r in config.bidir()["rules"] if r["direction"] == "in"]
        return render_template("mitigation.html", cfg=cfg, cfg_error=cfg_error, items=store.mitigations(),
                               status=store.mitigation_status(), modes=mt.MODES, rule_names=rule_names)

    # ---------------------------------------------------------------- relatorio por cliente
    @app.route("/relatorio-seguranca-bgp")
    def bgp_security_report_page():
        from .. import bgp_security_report as br
        clients=[];result=None;error=None
        selected=request.args.get("cliente","");hours=24
        try:
            cfg=config.bidir();profile=config.profile(cfg)
            clients=br.customers(cfg,profile)
            hours=int(request.args.get("hours","24"))
            if selected!="":
                # Select by stable name+ASN, not an index supplied by a stale form.
                idx=next((i for i,c in enumerate(clients) if "%s / AS%d"%(c["name"],c["asn"])==selected),None)
                if idx is None: raise ValueError("Cliente BGP não encontrado")
                result=br.collect(store._q,cfg,profile,idx,hours)
                audit("relatorio_seguranca_bgp",selected+" "+str(hours)+"h")
                fmt=request.args.get("formato")
                if fmt in ("txt","csv"):
                    data=br.render_text(result) if fmt=="txt" else br.render_csv(result)
                    return Response(data,content_type=("text/plain" if fmt=="txt" else "text/csv")+"; charset=utf-8",headers={"Content-Disposition":"attachment; filename=orbyflow-seguranca-bgp."+fmt,"Cache-Control":"no-store"})
        except ValueError as exc: error=str(exc)
        except Exception:
            app.logger.exception("Relatório de segurança BGP indisponível")
            error="Relatório indisponível; confira os logs e a configuração."
        return render_template("bgp_security_report.html",clients=clients,selected=selected,hours=hours,result=result,error=error,notes=br.NOTES)

    @app.route("/relatorio")
    def report_page():
        from datetime import timedelta as td, timezone as dt_timezone
        from zoneinfo import ZoneInfo
        from .. import customer_report as cr
        from ..abuse_lookup import fmt_ts, parse_time
        from ..bidir_config import build_scopes
        from ..customers import build_identifier
        a = request.args
        form = {"cliente": a.get("cliente", ""), "alvo": a.get("alvo", "").strip()[:2000], "inicio": a.get("inicio", ""),
                "fim": a.get("fim", "")}
        form["tz"] = a.get("tz") if a.get("tz") in TZ_CHOICES else "America/Sao_Paulo"
        tz = dt_timezone.utc if form["tz"] == "UTC" else ZoneInfo(form["tz"])
        customers = store.customers() or []
        report, text, error, title = None, "", None, ""
        if form["cliente"] or form["alvo"]:
            try:
                if form["cliente"]:
                    c = next((x for x in customers if str(x["id"]) == form["cliente"]), None)
                    if not c:
                        raise cr.ReportError("cliente não encontrado")
                    nets, title = cr.parse_targets(" ".join(c["prefixes"])), c["name"]
                else:
                    nets = cr.parse_targets(form["alvo"])
                end = parse_time(form["fim"], tz) if form["fim"].strip() else dt_now_utc()
                start = parse_time(form["inicio"], tz) if form["inicio"].strip() else end - td(days=1)
                if start is None or end is None:
                    raise cr.ReportError("horário não reconhecido (use 2026-10-30 14:05)")
                cfg = config.bidir()
                scopes = build_scopes(cfg, config.profile(cfg))
                radius_path = config.p.radius if config.p.radius.exists() else None

                def run_report(db):
                    ident = build_identifier(db, radius_path)
                    try:
                        return cr.build(db.cursor(), nets, start, end, cfg["source"], scopes, ident)
                    finally:
                        if ident is not None and ident.radius is not None:
                            ident.radius.close()
                report = store.with_connection(run_report)
                text = cr.render_text(report, lambda t: fmt_ts(t, tz), title)
                audit("relatorio", "%s %s a %s" % (title or " ".join(report["alvos"])[:200], start, end))
                if a.get("formato") == "txt":
                    name = "relatorio-%s.txt" % (re.sub(r"[^A-Za-z0-9_.-]+", "_", title or report["alvos"][0])[:60])
                    return app.response_class(text + "\n", mimetype="text/plain; charset=utf-8",
                                              headers={"Content-Disposition": "attachment; filename=%s" % name})
            except (cr.ReportError, ValueError) as exc:
                error = str(exc)
        return render_template("report.html", form=form, customers=customers, report=report, text=text, error=error,
                               title=title, tz=tz, tz_choices=TZ_CHOICES, ts=fmt_ts, human_bytes=cr.human_bytes)

    # ---------------------------------------------------------------- ataques (tela unica)
    geo_cache = {}

    def geo():
        """GeoLite2 (ASN/pais) dos IPs remotos, se o painel tiver leitura das bases; senao None."""
        if "g" not in geo_cache:
            geo_cache["g"] = None
            try:
                from ..enrichment import Enricher
                asn = env.get("ORBYMON_ASN_MMDB") or "/var/lib/orbymon/geoip/GeoLite2-ASN.mmdb"
                city = env.get("ORBYMON_CITY_MMDB") or "/var/lib/orbymon/geoip/GeoLite2-City.mmdb"
                paths = [p if os.access(p, os.R_OK) else None for p in (asn, city)]
                if any(paths):
                    geo_cache["g"] = Enricher(*paths)
            except Exception:
                geo_cache["g"] = None
        return geo_cache["g"]

    def click_flows(source):
        from ..attacks import ClickFlows
        from ..clickhouse import Client, ClickHouseError
        try:
            client = Client.from_env(env, timeout=30)
        except ClickHouseError:
            return None
        return ClickFlows(client, source) if client else None

    def attacks_csv(attacks, tz, tzname, fmt_ts, at):
        """Exporta a lista filtrada de ataques (CSV com BOM e ';' para abrir direto no Excel)."""
        import csv
        import io

        from ..investigation_reports import safe
        out = io.StringIO()
        w = csv.writer(out, delimiter=";", lineterminator="\r\n")
        w.writerow(["inicio (%s)" % tzname, "fim (%s)" % tzname, "duracao_min", "eventos", "sentido", "origem", "destino",
                    "protocolo", "portas_top", "tipo_ip", "pool", "assinantes_top", "ips_remotos_top", "pico_pps",
                    "pico_mbps", "alocacoes_por_min", "portas_ativas", "regra", "severidade", "deteccao", "evidencia", "inicio_utc", "fim_utc",
                    "porta_origem","porta_destino","servico_provavel","ip_publico_pool","ip_interno_pool"])
        for x in attacks:
            ports = ", ".join("%s/%s (%s)" % (p.get("protocolo"), p.get("porta"), p.get("destinos"))
                              for p in (x.get("ports_top") or [])[:5])
            w.writerow([safe(v) for v in (
                fmt_ts(x["start"], tz), fmt_ts(x["end"], tz), x["minutes"], x["events"],
                "recebido" if x["direction"] == "in" else "originado", (" ".join(x["remotes_top"]) if x["direction"]=="in" and x["remotes_top"] else x["origem"]),
                (" ".join(x["remotes_top"]) if x["direction"]=="out" and x["remotes_top"] else x["destino"]),
                x.get("protocol") or "", ports, at.SCOPE_PT.get(x["scope"], x["scope"]), x.get("pool") or "",
                " ".join(x.get("subs_top") or []) if g.nat_access else "", " ".join(x.get("remotes_top") or []),
                "" if x["detection"]=="c2" else round(x["pps"]),
                "" if x["detection"]=="c2" else round(x["mbps"], 2), x["allocs"], x["active_ports"], x["rule"], x["severity"],
                x["detection"], x["confidence"], fmt_ts(x["start"]), fmt_ts(x["end"]), x["porta_origem"],
                x["porta_destino"], x["service"], x["entity"] if x["scope"]=="cgnat_pool" else "",
                x.get("pool_sub","") if g.nat_access else "")])
        name = "ataques-%s.csv" % dt_now_utc().strftime("%Y%m%d-%H%M%S")
        return Response("\ufeff" + out.getvalue(), mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=" + name})

    @app.route("/ataques", methods=["GET", "POST"])
    def attacks_page():
        from datetime import timezone as dt_timezone
        from zoneinfo import ZoneInfo
        from .. import attacks as at
        from ..abuse_lookup import fmt_ts, parse_time
        # Mutacoes SOC somente por POST autenticado + CSRF global.
        # Nao altera incidentes F4, Telegram, NAT nem mitigacao.
        if request.method == "POST":
            from .. import soc_case_store as sc
            from ..soc_notification_preview import preview as soc_preview
            action = request.form.get("soc_action", "")
            if action not in ("sync", "state"):
                abort(400, "Acao SOC desconhecida")
            tzpost = request.form.get("tz", "America/Sao_Paulo")
            if tzpost not in TZ_CHOICES:
                tzpost = "America/Sao_Paulo"
            try:
                if action == "sync":
                    from datetime import datetime as soc_datetime
                    raw_end = request.form.get("bucket_end", "")
                    try:
                        requested_end = soc_datetime.strptime(raw_end, "%Y-%m-%dT%H:%M:%S")
                    except ValueError:
                        raise ValueError("Fim da janela UTC invalido; consulte novamente a janela")
                    if requested_end.minute or requested_end.second:
                        raise ValueError("Fim da janela deve ser uma hora cheia UTC")
                    def register(db):
                        # Registrar exatamente a janela exibida no momento do clique;
                        # nao trocar silenciosamente de janela ao virar a hora.
                        end, items = soc_preview(db.cursor(), requested_end)
                        return end, sc.sync(db, end, items)
                    end, saved = store.with_connection(register)
                    audit("soc_cases_sync", "%s UTC: %s casos, %s observacoes novas" %
                          (end, saved["cases_seen"], saved["observations_added"]))
                    flash("SOC: %d caso(s) observado(s), %d nova(s) observacao(oes). "
                          "Nenhum aviso enviado." %
                          (saved["cases_seen"], saved["observations_added"]), "soc")
                elif action == "state":
                    case_id = request.form.get("case_id", "")
                    state = request.form.get("state", "")
                    note = request.form.get("note", "")
                    changed = store.with_connection(
                        lambda db: sc.set_state(db, case_id, state, note, g.user["username"]))
                    if changed:
                        audit("soc_case_decision", "%s %s" % (case_id, state))
                    flash("SOC: estado atualizado e decisao auditada." if changed
                          else "SOC: caso sem alteracao (estado e nota ja registrados).",
                          "soc")
            except ValueError as exc:
                flash("SOC: %s" % exc, "soc")
            except Exception as exc:
                app.logger.exception("Falha em operacao de caso SOC")
                # Erro de operacao SQL sem expor consulta, senha ou dados privados.
                # O historico MariaDB e o journal do serviço continuam a fonte
                # diagnostica; mostrar no mesmo painel que o operador usa.
                args = getattr(exc, "args", ())
                code = args[0] if args and isinstance(args[0], int) else None
                if code in (1044, 1142, 1143):
                    flash("SOC: permissao de escrita negada no MariaDB (erro %s). "
                          "Conferir UPDATE em orby_soc_cases e INSERT em "
                          "orby_soc_case_decisions para o usuario do Admin." % code, "soc")
                elif code == 1146:
                    flash("SOC: tabela de casos ausente no MariaDB do painel (erro 1146). "
                          "Conferir banco/porta e migracao.", "soc")
                else:
                    flash("SOC: falha ao gravar decisao; alteracao nao confirmada. "
                          "Consultar journalctl -u orbymon-admin.service.", "soc")
            return redirect(url_for("attacks_page", soc_cases="1", tz=tzpost))
        a = request.args
        tzname = a.get("tz") if a.get("tz") in TZ_CHOICES else "America/Sao_Paulo"
        tz = dt_timezone.utc if tzname == "UTC" else ZoneInfo(tzname)
        customers = store.customers() or []
        cfg = config.bidir()
        rules = sorted({r["name"] for r in cfg.get("rules", [])} | {r["name"] for r in cfg.get("nat_rules", [])})
        form = {k: a.get(k, "") for k in ("inicio", "fim", "sentido", "ip", "cliente", "remoto", "porta", "proto",
                                           "regra", "sev", "tipo")}
        form["tz"] = tzname
        attacks, total, error, note, backend = [], 0, None, "", ""
        try:
            f = at.parse_filters(a, dt_now_utc(), parse_time, tz, customers)
            f["security_only"] = not f["tipo"] and form["tipo"] != "all"
            click = click_flows(cfg["source"])

            def run(db):
                cur = db.cursor()
                try:
                    cur.execute("SET SESSION max_statement_time=30")
                except Exception:
                    pass
                remote_locals = None
                if f["remoto"] and click is not None:
                    try:
                        remote_locals = click.locals_for_remote(f["remoto"], f["start"] - timedelta(hours=1), f["end"])
                    except Exception:
                        remote_locals = None
                analyses = []
                try:
                    cur.execute("SELECT direction,rule_name,local_ip,subscriber_ip,event_time,`vector` FROM "
                                "orby_attack_analysis WHERE event_time>=%s AND event_time<=%s ORDER BY event_time "
                                "LIMIT 20000", (f["start"], f["end"]))
                    analyses = cur.fetchall()
                except Exception:
                    pass
                return at.fetch_events(cur, f, remote_locals), remote_locals, analyses
            events, remote_locals, analyses = store.with_connection(run)
            if a.get("export")=="events":
                if len(events)>=at.MAX_EVENTS:
                    raise at.AttackError("Limite de eventos atingido. Reduza o período antes de exportar.")
                from ..investigation_reports import events_csv
                audit("exportar_eventos",f"{len(events)} eventos")
                return Response(events_csv(events,tz,tzname,g.nat_access),
                                content_type="text/csv; charset=utf-8",
                                headers={"Content-Disposition":"attachment; filename=orbyflow-eventos.csv"})
            attacks, total = at.group_events(events)
            by_target = {}
            for d_, rule_, lip, sip, t_, vec in analyses:
                for ent in {lip, sip} - {""}:
                    by_target.setdefault((d_, rule_, ent), []).append((t_, vec))
            for x in attacks:                       # vetor da analise automatica mais recente dentro do ataque
                found = [v for t_, v in by_target.get((x["direction"], x["rule"], x["entity"]), ())
                         if x["start"] - timedelta(minutes=1) <= t_ <= x["last"]]
                x["vector"] = found[-1] if found and x["detection"] != "nat" and x["scope"] != "cgnat_pool" else ""
            if f["remoto"] and remote_locals is None:
                note = ("IP remoto procurado entre os principais IPs de cada ataque. Com o ClickHouse ligado, "
                        "a busca considera todos os fluxos.")
            if len(events) >= at.MAX_EVENTS:
                note = (note + " " if note else "") + "Muitos eventos: mostrando os %d mais antigos; reduza o período." \
                    % at.MAX_EVENTS
            backend = "ClickHouse" if click is not None else "MariaDB"
        except at.AttackError as exc:
            error = str(exc)
        from ..soc_triage import assess as assess_soc, confidence
        for x in attacks:
            x["confidence"] = confidence(x)
            x["triage"] = assess_soc(x)
            x["link"] = url_for("attack_detail", tz=tzname, **at.key_params(x))
        if a.get("export") == "csv" and not error:
            if len(events)>=at.MAX_EVENTS or total>len(attacks):
                return render_template("message.html",title="Exportação",text="Reduza o período para exportar todos os grupos."), 422
            audit("exportar_ocorrencias",f"{total} grupos")
            return attacks_csv(attacks, tz, tzname, fmt_ts, at)
        # Consulta opt-in na pagina JA existente. Sem novas rotas, eventos,
        # agendamentos ou Telegram. Nao executa em cada carregamento normal.
        soc_end, soc_items, soc_error = None, [], None
        soc_requested = a.get("soc_preview") == "1"
        if soc_requested and not error:
            try:
                from ..soc_notification_preview import preview as soc_preview
                soc_end, soc_items = store.with_connection(lambda db: soc_preview(db.cursor()))
            except Exception:
                app.logger.exception("Falha ao simular a revisao SOC em modo leitura")
                soc_error = "Simulacao SOC indisponivel: verificar cobertura 6h ou consultas MariaDB."
        # Auditoria de qualidade opt-in; nenhuma regra/limiar e modificado.
        soc_calibration_requested = a.get("soc_calibration") == "1"
        soc_calibration, soc_calibration_error = None, None
        if soc_calibration_requested and not error:
            try:
                from ..soc_calibration import audit as audit_soc
                soc_calibration = store.with_connection(lambda db: audit_soc(db.cursor()))
            except Exception:
                app.logger.exception("Falha na auditoria SOC de calibracao")
                soc_calibration_error = (
                    "Auditoria indisponivel; conferir cobertura, limites e MariaDB. "
                    "Dados ausentes nao comprovam ausencia de sinais."
                )
        soc_cases_requested = soc_requested or a.get("soc_cases") == "1"
        soc_cases, soc_decisions, soc_cases_error = [], [], None
        if soc_cases_requested and not error:
            try:
                from ..soc_case_store import list_cases, list_decisions
                def read_cases(db):
                    cur = db.cursor()
                    return list_cases(cur), list_decisions(cur)
                soc_cases, soc_decisions = store.with_connection(read_cases)
            except Exception:
                app.logger.exception("Falha ao consultar casos SOC")
                soc_cases_error = "Casos SOC indisponiveis: confira migracao e acesso ao banco."
        pages = max(1,(len(attacks)+49)//50)
        page = min(pages,max(1,a.get("pagina",1,type=int)))
        visible = attacks if a.get("pagina")=="todas" else attacks[(page-1)*50:page*50]
        return render_template("attacks.html", visible=visible,page=page,pages=pages,sampling=sampling_label(cfg), form=form, attacks=attacks, total=total, error=error, note=note,
                               customers=customers, rules=rules, tz=tz, tz_choices=TZ_CHOICES, ts=fmt_ts,
                               human=at.human, mbps=at.mbps, scope_pt=at.SCOPE_PT, backend=backend,
                               soc_requested=soc_requested, soc_end=soc_end, soc_items=soc_items,
                               soc_error=soc_error, soc_cases_requested=soc_cases_requested,
                               soc_cases=soc_cases, soc_decisions=soc_decisions,
                               soc_cases_error=soc_cases_error,
                               soc_calibration_requested=soc_calibration_requested,
                               soc_calibration=soc_calibration,
                               soc_calibration_error=soc_calibration_error)

    @app.route("/ataques/detalhe")
    def attack_detail():
        from datetime import timezone as dt_timezone
        from zoneinfo import ZoneInfo
        from .. import attacks as at
        from ..abuse_lookup import fmt_ts
        from ..customer_report import human_bytes
        from ..customers import build_identifier
        a = request.args
        tzname = a.get("tz") if a.get("tz") in TZ_CHOICES else "America/Sao_Paulo"
        tz = dt_timezone.utc if tzname == "UTC" else ZoneInfo(tzname)
        try:
            k = at.parse_key(a)
        except at.AttackError as exc:
            return render_template("message.html", title="Ataque", text=str(exc)), 400
        remote = None
        if a.get("remoto"):
            try:
                from ipaddress import ip_address
                remote = str(ip_address(a["remoto"].strip()))
            except ValueError:
                remote = None
        cfg = config.bidir()
        click = click_flows(cfg["source"])
        radius_path = config.p.radius if config.p.radius.exists() else None

        def run(db):
            cur = db.cursor()
            try:
                cur.execute("SET SESSION max_statement_time=40")
            except Exception:
                pass
            d = at.build_detail(cur, k, at.MariaFlows(cur, cfg["source"]), click, geo(), remote)
            from ..soc_triage import assess as assess_soc, confidence as confidence_pool
            if k["scope"] == "cgnat_pool":
                # Não ampliar um recorte individual para vetores, RADIUS ou sinais de todo o pool.
                d.update(triage=assess_soc(d["attack"]),analyses=[],correlation=None,
                         confidence=confidence_pool(d["attack"]))
                if d["flows"] and not g.nat_access:
                    d["flows"]["outros"] = []
                    for conversation in d["flows"]["conversas"]:
                        conversation["subscriber_ip"] = ""
                return d, ""
            d["triage"] = assess_soc(d.get("attack"))
            # Correlacao somente leitura: F4 + scans + BGP + indicadores C2.
            # Dados incompletos nunca sao apresentados como ausência de ataques.
            try:
                from ..attack_correlation import correlate
                d["correlation"] = correlate(cur, k, d.get("attack"))
            except Exception:
                app.logger.exception("Falha na correlacao de evidencias do incidente")
                d["correlation"] = {
                    "assessment": "Correlacao indisponivel (fontes incompletas)",
                    "signals": [], "missing": ["correlacao"],
                    "limitations": ["Nao concluir ausencia de ataque sem evidencias."],
                    "verdict": "investigacao_humana",
                }
            # Prioridade apenas visual, calculada dos resultados ja consultados:
            # sem SQL adicional, alteracao de incidentes ou novos alertas.
            from ..soc_triage import confidence
            d["confidence"] = confidence(d.get("attack"), d["correlation"])
            from ..soc_priority import assess_priority
            d["priority"] = assess_priority(k, d.get("attack"), d["correlation"], d["triage"])
            d["analyses"] = []
            try:                                     # analise automatica (attack_analysis), se instalada
                col = "subscriber_ip" if k["entity_col"] == "subscriber_ip" else "local_ip"
                cur.execute("SELECT event_time,`vector`,summary,details FROM orby_attack_analysis WHERE event_time>=%s "
                            "AND event_time<%s AND direction=%s AND rule_name=%s AND " + col + "=%s ORDER BY "
                            "event_time DESC LIMIT 12", (k["start"], k["end"], k["direction"], k["rule"], k["entity"]))
                for t, vector, summ, det in cur.fetchall():
                    try:
                        det = json.loads(det) if isinstance(det, (str, bytes)) else (det or {})
                    except ValueError:
                        det = {}
                    d["analyses"].append({"time": t, "vector": vector, "summary": summ, "d": det})
            except Exception:
                pass
            who = ""
            try:
                ident = build_identifier(db, radius_path)
                if ident is not None:
                    who = ident(k["entity"], k["end"]) or ""
                    if ident.radius is not None:
                        ident.radius.close()
            except Exception:
                who = ""
            return d, who
        try:
            d, who = store.with_connection(run)
        except at.AttackError as exc:
            return render_template("message.html",title="Ocorrência",text=str(exc)),400
        text = at.summary_text(d, lambda t: fmt_ts(t, tz) + (" (%s)" % tzname), who)
        audit("ataque", "%s %s %s a %s" % (k["direction"], k["entity"], k["start"], k["end"]))
        chart = at.svg_series(d["flows"]["minutos"], tz=tz) if d["flows"] else ""
        chart_mbps = at.svg_series(d["flows"]["minutos"], "bytes", divisor=60 / 8 * 1e6, label="Mbps", tz=tz) \
            if d["flows"] else ""
        report_link = url_for("report_page", alvo=k["entity"], inicio=(k["start"] - timedelta(hours=1))
                              .strftime("%Y-%m-%d %H:%M"), fim=(k["end"] + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M"),
                              tz="UTC")
        return render_template("attack_detail.html", sampling=sampling_label(cfg), d=d, k=k, who=who, text=text, chart=chart, chart_mbps=chart_mbps,
                               tz=tz, tzname=tzname, ts=fmt_ts, human=at.human, mbps=at.mbps, human_bytes=human_bytes,
                               scope_pt=at.SCOPE_PT, remote=remote, report_link=report_link,
                               back=url_for("attacks_page", ip=k["entity"], tz=tzname),
                               base_args={x: v for x, v in a.items() if x != "remoto"})

    # ---------------------------------------------------------------- e-mail e webhook
    @app.route("/avisos", methods=["GET", "POST"])
    def channels_page():
        from urllib.parse import urlsplit
        from .. import channels as chn
        current = config.notify()
        f = request.form
        shown = current
        if request.method == "POST":
            try:
                values = {k: f.get(k, "").strip() for k in chn.NOTIFY_KEYS}
                for secret in chn.SECRET_KEYS:                      # vazio = manter
                    if not values[secret]:
                        values[secret] = current.get(secret, "")
                if f.get("remover_email") == "1":
                    values["SMTP_HOST"] = ""
                if f.get("remover_webhook") == "1":
                    values["WEBHOOK_URL"] = ""
                clean = chn.validate(values)
                clean["SMTP_PASSWORD"] = values["SMTP_PASSWORD"] if clean["SMTP_HOST"] else ""
                clean["WEBHOOK_URL"] = values["WEBHOOK_URL"]
                if f.get("action") == "testar":
                    sent, failed = [], []
                    site = config.telegram().get("ORBYMON_SITE_NAME", "")
                    for ch in chn.extras_from_env(clean, site):
                        try:
                            ch.send("🛡️ <b>Teste de aviso do OrbyFlow</b>\nEnviado por %s pelo painel." % g.user["username"])
                            sent.append(repr(ch))
                        except Exception as exc:
                            failed.append("%r: %s" % (ch, (str(exc) if repr(ch) == "e-mail" else type(exc).__name__)[:200]))
                    audit("avisos_teste", "ok: %s; falha: %s" % (", ".join(sent) or "-", "; ".join(failed) or "-"))
                    flash("Teste: %s%s" % (("enviado por " + ", ".join(sent)) if sent else "nada enviado",
                                           (" · falhou " + "; ".join(failed)) if failed else ""))
                    shown = clean
                else:
                    config.save_notify(clean)
                    audit("avisos_salvos", "e-mail: %s; webhook: %s" % (
                        ("%s:%s -> %s" % (clean["SMTP_HOST"], clean["SMTP_PORT"], clean["SMTP_TO"])) if clean["SMTP_HOST"]
                        else "desligado", ("%s (%s)" % (urlsplit(clean["WEBHOOK_URL"]).hostname, clean["WEBHOOK_FORMAT"]))
                        if clean["WEBHOOK_URL"] else "desligado"))
                    flash("Avisos salvos. Valem a partir da próxima execução de cada serviço.")
                    return redirect(url_for("channels_page"))
            except chn.ChannelError as exc:
                flash("Não salvo: %s" % exc)
                shown = {k: f.get(k, "") for k in chn.NOTIFY_KEYS}
        view = {k: shown.get(k, "") for k in chn.NOTIFY_KEYS if k not in chn.SECRET_KEYS}
        hook = current.get("WEBHOOK_URL", "")
        return render_template("channels.html", v=view, formats=chn.FORMATS,
                               has_password=bool(current.get("SMTP_PASSWORD")),
                               webhook_host=urlsplit(hook).hostname if hook else "")

    # ---------------------------------------------------------------- backup
    @app.route("/backup")
    def backup_page():
        from datetime import datetime as dt
        from ..health import check_backup, latest_backups
        try:
            files = [{"name": n, "size": sz, "when": dt.fromtimestamp(mt).strftime("%d/%m/%Y %H:%M")}
                     for n, sz, mt in latest_backups(str(config.p.backups_dir))]
            status = check_backup(str(config.p.backups_dir))
        except OSError:
            files, status = None, None
        return render_template("backup.html", files=files, status=status, folder=str(config.p.backups_dir))

    # ---------------------------------------------------------------- saude
    @app.route("/saude")
    def health_page():
        from datetime import datetime as dt, timezone as dt_timezone
        items = store.health_items()
        now = dt.now(dt_timezone.utc).replace(tzinfo=None)
        updated = max((i["updated_at"] for i in items), default=None) if items else None
        stale = updated is None or (now - updated).total_seconds() > 600
        return render_template("health.html", items=items or [], updated=updated, stale=stale, now=now,
                               installed=items is not None)

    # ---------------------------------------------------------------- etapa 2: excecoes e linha de base
    @app.route("/excecoes", methods=["GET", "POST"])
    def exceptions_page():
        from .. import exceptions as ex
        cfg = config.bidir()
        rule_names = [r["name"] for r in cfg["rules"]]
        f = request.form
        form = {"kind": request.args.get("kind", "cidr"), "value": request.args.get("value", ""),
                "side": request.args.get("side", "remote"), "direction": request.args.get("direction", "any"),
                "rule_name": request.args.get("rule", ""), "action": request.args.get("action", "ignore"),
                "factor": request.args.get("factor", "3"), "note": "", "days": ""}
        if request.method == "POST":
            action = f.get("action")
            try:
                if action == "excluir":
                    eid = int(f.get("id", 0))
                    item = next((x for x in store.exceptions() if x["id"] == eid), None)
                    if item and store.delete_exception(eid):
                        audit("excecao_excluida", ex.describe(item))
                        flash("Exceção removida. O detector deixa de usá-la no próximo minuto.")
                    return redirect(url_for("exceptions_page"))
                if action == "sincronizar":
                    flash("Prefixos: %s" % (store.sync_exception(int(f.get("id", 0))) or "nada a atualizar"))
                    return redirect(url_for("exceptions_page"))
                if action == "preset":
                    asn = int(f.get("asn", 0))
                    if asn not in dict((a, n) for n, a in ex.PRESETS):
                        raise ex.ExceptionError("grupo desconhecido")
                    name = dict((a, n) for n, a in ex.PRESETS)[asn]
                    e = ex.validate("asn", str(asn), "remote", f.get("direction", "in"), f.get("rule_name", ""),
                                    "ignore", 1, name)
                else:
                    form = {k: f.get(k, "") for k in form}
                    e = ex.validate(form["kind"], form["value"], form["side"], form["direction"], form["rule_name"],
                                    form["action"], form["factor"], form["note"], form["days"] or None)
                if e["rule_name"] and e["rule_name"] not in rule_names:
                    raise ex.ExceptionError("regra desconhecida")
                eid = store.save_exception(e, g.user["username"])
                audit("excecao_salva", ex.describe(e) + (" — " + e["note"] if e["note"] else ""))
                msg = "Exceção salva: %s." % ex.describe(e)
                if e["kind"] == "asn":
                    msg += " Prefixos: %s" % (store.sync_exception(eid) or "consulta pendente (atualização diária)")
                flash(msg)
                return redirect(url_for("exceptions_page"))
            except (ex.ExceptionError, ValueError) as exc:
                flash("Não salvo: %s" % exc)
        return render_template("exceptions.html", items=store.exceptions(), form=form, rule_names=rule_names,
                               presets=ex.PRESETS, describe=ex.describe)

    @app.route("/base", methods=["GET", "POST"])
    def baseline_page():
        from .. import baseline as bl
        cfg = config.bidir()
        if request.method == "POST":
            f = request.form

            def apply():
                new = copy.deepcopy(cfg)
                new["dynamic_thresholds"] = {
                    "enabled": f.get("enabled") == "1", "factor": float(f.get("factor", "2").replace(",", ".")),
                    "min_days": int(f.get("min_days", 3)),
                    "floor_ratio": float(f.get("floor_pct", "25").replace(",", ".")) / 100,
                    "timezone": f.get("timezone", "America/Sao_Paulo")}
                config.save_bidir(new)
                return new["dynamic_thresholds"]
            safe("limite_dinamico", apply, "Configuração salva. O detector usa no próximo minuto.")
            return redirect(url_for("baseline_page", r=request.args.get("r", 0), s=request.args.get("s", "")))
        st = bl.settings(cfg)
        table = store.baseline_table()
        rules = [r for r in cfg["rules"]]
        try:
            ri = min(max(int(request.args.get("r", 0)), 0), len(rules) - 1)
        except ValueError:
            ri = 0
        rule = rules[ri]
        scope = request.args.get("s") if request.args.get("s") in rule["limits"] else next(iter(rule["limits"]))
        prof = bl.profile(table, cfg, rule, scope)
        charts = {(dt, m): _svg_hours(prof[dt], m) for dt in bl.DAYTYPES for m in bl.METRICS
                  if m in rule["limits"][scope]}
        coverage = {}
        for (rn, sc, _dt, _h, _m), (_v, days) in table.items():
            k = (rn, sc)
            coverage[k] = max(coverage.get(k, 0), days)
        _, report = config.calibration_proposal()
        offenders = []
        for e in (report or {}).get("regras", []):
            for o in e.get("reincidentes", []):
                offenders.append(dict(o, regra=e["regra"]))
        offenders.sort(key=lambda o: -o["alarmes"])
        direction = {r["name"]: r["direction"] for r in rules}
        return render_template("baseline.html", st=st, rules=rules, ri=ri, rule=rule, scope=scope, prof=prof,
                               charts=charts, coverage=coverage, offenders=offenders[:20], direction=direction,
                               daytypes=bl.DAYTYPES, tz_choices=TZ_CHOICES, report=report)


    return app


TZ_CHOICES = ("America/Sao_Paulo", "UTC", "America/Bahia", "America/Manaus", "Europe/Berlin", "Europe/London",
              "Europe/Paris", "America/New_York", "America/Chicago", "America/Los_Angeles", "Asia/Tokyo")


class _Rendered(Exception):
    """Interrompe o tratamento do POST e segue para renderizar a pagina (sem redirecionar)."""


def dt_now_utc():
    from datetime import datetime as dt, timezone as dt_timezone
    return dt.now(dt_timezone.utc).replace(tzinfo=None, microsecond=0)


def _svg_hours(hours, metric, width=720, height=150):
    """Barras por hora: limite efetivo (cheio) sobre o limite fixo (contorno) e o p99,9 medido (traço)."""
    top = max([h[metric]["static"] for h in hours] + [h[metric]["base"] or 0 for h in hours]) or 1.0
    bw = width / 24.0
    y = lambda v: height - 18 - (v / top) * (height - 30)
    parts = ['<svg class="chart hours" viewBox="0 0 %d %d" role="img" aria-label="Limite por hora">' % (width, height)]
    for h in hours:
        m, x = h[metric], h["hour"] * bw
        parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" class="static"/>'
                     % (x + 2, y(m["static"]), bw - 4, height - 18 - y(m["static"])))
        parts.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" class="%s"/>'
                     % (x + 2, y(m["limit"]), bw - 4, height - 18 - y(m["limit"]), "dyn" if h["dynamic"] else "fix"))
        if m["base"] is not None:
            parts.append('<line x1="%.1f" x2="%.1f" y1="%.1f" y2="%.1f" class="base"/>'
                         % (x + 2, x + bw - 2, y(m["base"]), y(m["base"])))
        if h["hour"] % 3 == 0:
            parts.append('<text x="%.1f" y="%d" class="lbl">%02dh</text>' % (x + 2, height - 4, h["hour"]))
    parts.append('<text x="4" y="12" class="lbl">máx. %s</text></svg>' % ("%g" % round(top, 1)))
    return "".join(parts)


def _group_listings(rows):
    from ..reputation import detail_rank
    groups = {}
    for r in rows:
        g = groups.setdefault(r["entry"], {"entry": r["entry"], "scope": r["scope"], "pool": r["pool"], "lists": [],
                                           "detail": {}, "desde": r["desde"], "saiu": r["saiu"]})
        g["lists"].append(r)
        g["desde"] = min(g["desde"], r["desde"]) if g["desde"] and r["desde"] else g["desde"] or r["desde"]
        try:
            d = json.loads(r["detail"]) if isinstance(r["detail"], (str, bytes)) else (r["detail"] or {})
        except ValueError:
            d = {}
        if detail_rank(d) > detail_rank(g["detail"]):
            g["detail"] = d
    return list(groups.values())


def _net_summary(cfg, profile):
    return {"asns": cfg.get("asns"), "ipv4": profile["protected_cidrs"], "ipv6": cfg.get("ipv6_protected_cidrs"),
            "pools": profile["cgnat_pools"], "interna": profile["inside_private_cidrs"],
            "infra": cfg["extra_infrastructure_cidrs"], "a10": cfg.get("a10_sources")}


def _rules_diff(old, new):
    out = []
    for a, b in zip(old["rules"] + old["nat_rules"], new["rules"] + new["nat_rules"]):
        for key in sorted(set(a) | set(b)):
            if a.get(key) != b.get(key):
                out.append("%s.%s: %s -> %s" % (a["name"], key, json.dumps(a.get(key)), json.dumps(b.get(key))))
    for key in ("cooldown_minutes", "settle_minutes"):
        if old[key] != new[key]:
            out.append("%s: %s -> %s" % (key, old[key], new[key]))
    return out or ["sem mudancas"]


@functools.lru_cache(maxsize=1)
def wsgi_app():
    """Ponto de entrada do gunicorn: fmn_filters.admin.app:wsgi_app()"""
    return create_app()
