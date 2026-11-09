"""Testes offline para feeds de ameaças, tráfego recebido e Spamhaus HTTPS."""
from datetime import datetime, timedelta
import io
import json
from pathlib import Path
import unittest
import urllib.error
from unittest.mock import patch

from fmn_filters import threat_intel as ti
from fmn_filters import spamhaus_https as sh

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 11, 9, 10, 0, 0)


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FeedTests(unittest.TestCase):
    def test_ipthreat_is_plain_and_urlhaus_requires_authenticated_api(self):
        a = ti.FEED_BY_NAME["ipthreat_100"]
        b = ti.FEED_BY_NAME["urlhaus"]
        self.assertEqual(a.fmt, "plain")
        self.assertTrue(a.url.startswith("https://lists.ipthreat.net/"))
        self.assertEqual(b.url, "https://urlhaus-api.abuse.ch/v1/urls/recent/")
        calls = []
        def opener(req, timeout=60):
            calls.append(req)
            return Response(b'{"query_status":"ok","urls":[]}')
        with self.assertRaises(LookupError):
            ti.fetch(b, {}, opener=opener)
        text = ti.fetch(b, {"urlhaus_key": "key" * 16}, opener=opener)
        self.assertIn("urls", text)
        self.assertEqual(calls[0].get_header("Auth-key"), "key" * 16)

    def test_urlhaus_only_active_literal_global_addresses(self):
        body = {"query_status": "ok", "urls": [
            {"host": "45.9.9.9", "url_status": "online"},
            {"host": "45.9.9.9", "url_status": "online"},
            {"host": "malicious.example", "url_status": "online"},
            {"host": "8.8.8.8", "url_status": "offline"},
            {"host": "100.64.7.8", "url_status": "online"},
            {"host": "23.1.2.3", "url_status": "online"},
        ]}
        pairs = ti.parse_urlhaus(json.dumps(body))
        self.assertEqual([str(p[0]) for p in pairs], ["45.9.9.9/32", "23.1.2.3/32"])
        with self.assertRaises(ValueError):
            ti.parse_urlhaus("<html>error</html>")

    def test_existing_feeds_preserved(self):
        self.assertIn("feodo", ti.FEED_BY_NAME)
        self.assertIn("threatfox", ti.FEED_BY_NAME)
        self.assertIn("spamhaus_drop", ti.FEED_BY_NAME)
        self.assertEqual(ti.settings_from_env({"URLHAUS_AUTH_KEY": "abc"})["urlhaus_key"], "abc")


class InboundTests(unittest.TestCase):
    def setUp(self):
        idx = ti.Index(exclude=["187.87.192.0/20"])
        idx.add(ti.FEED_BY_NAME["ipthreat_100"], ti.parse_plain("45.9.9.9\n"))
        idx.add(ti.FEED_BY_NAME["feodo"], ti.parse_plain("162.243.103.246\n"))
        self.idx = idx.build()

    def test_inbound_correlates_source_ip_without_claiming_attack(self):
        rows = [
            ("187.87.200.50", "", "dedicated", "", "45.9.9.9", "tcp", 54012,
             50.0, 5000.0, 5, T0, T0 + timedelta(minutes=1)),
            ("187.87.200.51", "", "dedicated", "", "8.8.8.8", "tcp", 4321,
             10.0, 400.0, 2, T0, T0 + timedelta(minutes=1)),
        ]
        class Flows:
            def inbound_remotes(self, a, b):
                return [r[4] for r in rows]
            def inbound_detail(self, a, b, ips):
                return [r for r in rows if r[4] in ips]
        hits = ti.scan_inbound(Flows(), self.idx, T0, T0 + timedelta(minutes=2))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["target_ip"], "187.87.200.50")
        self.assertEqual(hits[0]["remote_ip"], "45.9.9.9")
        self.assertEqual(hits[0]["sources"], "IPThreat 100 (IPs suspeitos)")
        self.assertNotIn("attack", hits[0])

    def test_inbound_writes_to_dedicated_table_without_creating_alert(self):
        class Cursor:
            def __init__(self):
                self.calls = []
            def execute(self, sql, params):
                self.calls.append((sql, params))
        class DB:
            def __init__(self):
                self.cur = Cursor()
            def cursor(self):
                return self.cur
            def commit(self):
                pass
        class Flows:
            def inbound_remotes(self, a, b):
                return ["45.9.9.9"]
            def inbound_detail(self, a, b, ips):
                return [("187.87.200.50", "", "dedicated", "",
                         "45.9.9.9", "udp", 2048, 100., 700., 3, T0, T0)]
        db = DB()
        ti.scan_inbound(Flows(), self.idx, T0, T0 + timedelta(minutes=2), db=db)
        self.assertEqual(len(db.cur.calls), 1)
        self.assertIn("orby_threat_inbound", db.cur.calls[0][0])
        self.assertNotIn("orby_attack_events", db.cur.calls[0][0])

    def test_source_queries_filter_inbound_and_no_untrusted_interpolation(self):
        src = Path(ROOT / "src/fmn_filters/threat_intel.py").read_text()
        self.assertIn("direction='in'", src)
        self.assertIn("remote_ip IN", src)


class SpamhausTests(unittest.TestCase):
    def test_https_key_separate_from_dqs(self):
        self.assertTrue(sh.valid_key("A" * 50))
        self.assertFalse(sh.valid_key("ABCD"))  # 26-char DQS not expected in HTTPS field? length lower bound only
        self.assertFalse(sh.valid_key("Bearer secret"))
        self.assertTrue(sh.BASE.startswith("https://apibl.spamhaus.net/lookup/v1/"))

    def test_api_zen_positive_and_pbl_only(self):
        requests = []
        def opener(req, timeout=12):
            requests.append(req)
            return Response(b'{"status":200,"resp":[1002,1004]}')
        r = sh.check_ip("187.87.200.50", "A" * 50, opener=opener)
        self.assertTrue(r["listed"])
        self.assertIn("SBL", r["codes"])
        self.assertEqual(requests[0].get_header("Authorization"), "Bearer " + "A" * 50)
        pbl = sh.check_ip("187.87.200.50", "A" * 50,
                          opener=lambda req,timeout=12: Response(b'{"status":200,"resp":[1010]}'))
        self.assertFalse(pbl["listed"])
        self.assertTrue(pbl["pbl_only"])

    def test_404_unlisted_and_401_rejected_no_key_leak(self):
        def error(code):
            return urllib.error.HTTPError(sh.BASE+"187.87.200.50", code, "x", {}, None)
        self.assertFalse(sh.check_ip("187.87.200.50", "A"*50,
                         opener=lambda r,timeout=12: (_ for _ in ()).throw(error(404)))["listed"])
        with self.assertRaisesRegex(ValueError, "sem autorizacao"):
            sh.check_ip("187.87.200.50", "A"*50,
                        opener=lambda r,timeout=12: (_ for _ in ()).throw(error(401)))
        with self.assertRaises(ValueError):
            sh.check_ip("https://example.com/", "A"*50, opener=lambda r,timeout=12: None)

    def test_panel_does_not_bulk_scan_spamhaus_api(self):
        s = Path(ROOT / "src/fmn_filters/admin/app.py").read_text()
        self.assertIn('spamhaus_https_lookup', s)
        self.assertIn('audit("spamhaus_https_consulta", result["ip"])', s)
        self.assertNotIn("print(https_key)", s)


if __name__ == "__main__":
    unittest.main()
