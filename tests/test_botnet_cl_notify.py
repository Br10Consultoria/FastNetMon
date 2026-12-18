"""Regression tests: botnet.cl JSON, source freshness and Telegram C2 opt-in."""
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from pathlib import Path
from tempfile import TemporaryDirectory
import io
import os

from fmn_filters import threat_intel as ti
from fmn_filters import notify_threat_netmap as notify
from fmn_filters.notify_telegram import Settings

SAMPLE = [
    {"ip": "45.9.9.9", "families": ["mirai", "hajime"],
     "first_seen": "2026-12-18T11:00:00Z", "last_seen": "2026-12-18T12:00:00Z"},
    {"ip": "10.0.0.1", "families": ["ignored"]},
    {"ip": "45.9.9.9", "families": ["duplicate"]},
    {"ip": "192.0.2.2", "families": ["reserved"]},
    {"ip": "8.8.8.8", "families": ["sample"]},
]
NOW = datetime(2026, 12, 18, 13, 40)
ROW = ("100.80.0.239", "201.130.30.239", 2395, "45.9.9.9", 443,
       "tcp", "botnet.cl (C2 ativos e famílias)", "mirai", NOW-timedelta(minutes=4))


class FeedTests(unittest.TestCase):
    def test_botnet_cl_accepts_list_and_enriches_family(self):
        entries = ti.parse_botnet_cl(json.dumps(SAMPLE))
        self.assertEqual(len(entries), 2)
        self.assertEqual((str(entries[0][0]),entries[0][1],entries[0][2]),
                         ("45.9.9.9/32", 0, "duplicate, hajime, mirai"))
        idx = ti.Index()
        idx.add(ti.FEED_BY_NAME["botnet_cl"], entries)
        idx.build()
        self.assertEqual(ti.classify(idx.lookup("45.9.9.9"))[0], "bot")
        self.assertIn("hajime", ti.classify(idx.lookup("45.9.9.9"))[3])
    def test_botnet_cl_rejects_wrong_schema_and_empty(self):
        for obj in ({"unexpected": []}, [], {"items": []}, "text"):
            with self.subTest(obj=obj):
                with self.assertRaises(ValueError):
                    ti.parse_botnet_cl(json.dumps(obj))
    def test_botnet_cl_accepts_wrappers_and_escapes_untrusted_names(self):
        data = {"items": [{"ip": "8.8.8.8", "families": ["<mirai>&'"]}]}
        parsed = ti.parse_botnet_cl(json.dumps(data))
        self.assertEqual(parsed[0][2], "mirai")
    def test_cached_feed_refresh_and_invalid_payload_retains_last_good(self):
        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False
        calls = []
        invalid = [False]
        def opener(req, timeout=60):
            self.assertEqual(req.full_url, ti.BOTNET_CL_API)
            self.assertTrue(req.headers.get("User-agent"))
            calls.append(req.full_url)
            return Resp(b'{}' if invalid[0] else json.dumps(SAMPLE).encode())
        with TemporaryDirectory() as d:
            now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
            settings = {"refresh_h": 6, "disabled": {
                f.name for f in ti.FEEDS if f.name != "botnet_cl"}}
            result = ti.refresh(d, settings, opener=opener, now=now)
            self.assertEqual(result["botnet_cl"][2], 2)
            snapshot = Path(d, "botnet_cl.txt").read_text()
            self.assertNotIn("botnet_cl",
                ti.refresh(d, settings, opener=opener, now=now + timedelta(minutes=1)))
            self.assertEqual(len(calls), 1)
            invalid[0] = True
            bad = ti.refresh(d, settings, opener=opener,
                             now=now + timedelta(minutes=20), log=lambda *a: None)
            self.assertFalse(bad["botnet_cl"][0])
            self.assertEqual(snapshot, Path(d, "botnet_cl.txt").read_text())

    def test_nested_controller_wrapper_from_v2(self):
        data = {"status": "ok", "snapshot": {"hosts": [
            {"ip": "45.9.9.9", "families": ["mirai"]},
            {"ip": "45.9.9.9", "families": ["hajime"]},
            {"ip": "8.8.8.8", "families": ["other"]}]}}
        entries = ti.parse_botnet_cl(json.dumps(data))
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0][2], "hajime, mirai")

    def test_attack_events_are_not_c2_hosts(self):
        # This structure comes from botnet.cl /attacks, NOT the C2 feed:
        # the target.prefix is a victim, never a controller to blacklist.
        attacks = {"events": [{"id": "x", "family": "sixsayven",
                    "target": {"prefix": "172.247.36.20/32"},
                    "attack": {"protocol": "udp", "target_port": 80}}]}
        with self.assertRaises(ValueError):
            ti.parse_botnet_cl(json.dumps(attacks))
        self.assertNotIn("172.247.36.20",
            [str(item[0]) for item in ti.parse_botnet_cl(json.dumps(SAMPLE))])

    def test_other_feeds_still_registered(self):
        self.assertEqual(ti.FEED_BY_NAME["threatfox"].fmt,"threatfox")
        self.assertEqual(ti.FEED_BY_NAME["urlhaus"].fmt,"urlhaus")
        self.assertEqual(ti.FEED_BY_NAME["botnet_cl"].category,"bot")


class StandaloneCliTests(unittest.TestCase):
    def test_load_db_env_uses_file_if_shell_has_no_db_variables(self):
        with TemporaryDirectory() as d:
            path = Path(d, "pipeline.env")
            path.write_text("ORBYMON_DB_HOST='127.0.0.1'\n"
                            "ORBYMON_DB_NAME='orbymon'\n"
                            "ORBYMON_DB_USER='test_user'\n"
                            "ORBYMON_DB_PASSWORD='test_password'\n")
            blank = {}
            notify.load_db_env(path, blank)
            self.assertEqual(blank["ORBYMON_DB_HOST"], "127.0.0.1")
            self.assertEqual(blank["ORBYMON_DB_PASSWORD"], "test_password")

    def test_existing_db_settings_have_precedence(self):
        # Mesmo com arquivo diferente, as credenciais ja carregadas vencem.
        supplied = dict(ORBYMON_DB_HOST="localhost", ORBYMON_DB_NAME="orbymon",
                        ORBYMON_DB_USER="u", ORBYMON_DB_PASSWORD="existing")
        notify.load_db_env("/missing/path.env", supplied)
        self.assertEqual(supplied["ORBYMON_DB_PASSWORD"], "existing")

    def test_missing_db_file_explains_missing_variables_without_secrets(self):
        with self.assertRaisesRegex(ValueError, "ORBYMON_DB_HOST"):
            notify.load_db_env("/missing/path.env", {})


class FakeCursor:
    def __init__(self, state, rows):
        self.state, self.rows = state, rows
        self.sql = ""
        self.params = None
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def execute(self, sql, params=None):
        self.sql = sql
        self.params = params
        if sql.startswith("INSERT INTO orby_threat_c2_notify_state"):
            self.state[(params[0],params[1])] = (params[2],params[3])
    def fetchone(self):
        if "GET_LOCK" in self.sql: return (1,)
        if "RELEASE_LOCK" in self.sql: return (1,)
        if "SELECT last_bucket" in self.sql:
            return self.state.get(tuple(self.params))
        return None
    def fetchall(self): return self.rows


class FakeDB:
    def __init__(self, rows):
        self.rows, self.state, self.commits = rows, {}, 0
    def cursor(self): return FakeCursor(self.state, self.rows)
    def commit(self): self.commits += 1


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.db = FakeDB([ROW])
        self.settings = Settings("123:token",["-1001"],tz="America/Bahia")
        self.sent = []
        sent = self.sent
        class Bot:
            def __init__(self, token, chats):
                assert chats == ["-1001"]
            def send(self, text):
                sent.append(text)
        self.bot=Bot
    def test_send_once_and_not_repeated(self):
        self.assertEqual(notify.process(self.db,self.settings,NOW,
                                       factory=self.bot),1)
        self.assertEqual(notify.process(self.db,self.settings,NOW,
                                       factory=self.bot),0)
        self.assertEqual(len(self.sent),1)
        self.assertIn("100.80.0.239",self.sent[0])
        self.assertIn("2395",self.sent[0])
        self.assertIn("mirai",self.sent[0])
        self.assertIn("não comprova infecção",self.sent[0])
    def test_no_alert_for_only_reputation(self):
        # SQL always includes category='bot'; production DB enforces the filter.
        cur=self.db.cursor()
        notify.candidates(cur,NOW)
        self.assertIn("category='bot'",cur.sql)
    def test_dry_run_does_not_write_or_send(self):
        self.assertEqual(notify.process(self.db,self.settings,NOW,True,
                                       factory=self.bot),1)
        self.assertEqual(len(self.sent),0)
        self.assertEqual(len(self.db.state),0)
    def test_group_destinations_per_private_without_spam(self):
        second = ("100.80.0.239", "201.130.30.239", 2399,
                  "45.9.9.8", 8443, "udp", "botnet.cl", "hajime",
                  NOW-timedelta(minutes=3))
        third = ("100.80.0.240", "201.130.30.240", 2401,
                 "45.9.9.9", 80, "tcp", "botnet.cl", "mirai",
                 NOW-timedelta(minutes=2))
        self.db.rows = [ROW, second, third]
        self.assertEqual(notify.process(self.db,self.settings,NOW,
                                        factory=self.bot),2)
        self.assertEqual(len(self.sent),2)
        bundled = next(x for x in self.sent if "100.80.0.239" in x)
        self.assertIn("45.9.9.8",bundled)
        self.assertIn("45.9.9.9",bundled)
        self.assertIn("hajime",bundled)
        self.assertIn("mirai",bundled)
        self.assertEqual(notify.process(self.db,self.settings,NOW,
                                        factory=self.bot),0)

    def test_group_new_dest_does_not_bypass_hourly_reminder(self):
        self.assertEqual(notify.process(self.db,self.settings,NOW,
                                        factory=self.bot),1)
        self.db.rows = [("100.80.0.239", "201.130.30.239", 2400,
                        "45.9.9.8", 80, "tcp", "botnet.cl", "linkfog",
                        NOW-timedelta(minutes=1))]
        self.assertEqual(notify.process(self.db,self.settings,NOW,
                                        factory=self.bot),0)
        self.assertEqual(len(self.sent),1)

    def test_failures_not_marked_sent(self):
        class Down:
            def __init__(self, *a): pass
            def send(self, text): raise OSError("offline")
        with self.assertRaises(RuntimeError):
            notify.process(self.db,self.settings,NOW,factory=Down)
        self.assertEqual(self.db.state,{})
    def test_html_escape_in_telegram(self):
        row=list(ROW); row[7]="<script>&"
        msg=notify.message(self.settings,notify.group_contacts([tuple(row)])[0])
        self.assertNotIn("<script>",msg)
        self.assertIn("&lt;script&gt;&amp;",msg)


if __name__ == "__main__":
    unittest.main()
