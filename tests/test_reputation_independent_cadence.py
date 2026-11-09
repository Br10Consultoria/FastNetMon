"""AbuseIPDB possui agendamento independente de DNSBL para evitar scans perdidos/quota estourada."""
from datetime import datetime, timedelta
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import json

from fmn_filters import reputation as rep

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "rules/bidir.example.json").read_text())
PROFILE = json.loads((ROOT / "rules/cgnat-profiles.a10.json").read_text())
NOW = datetime(2026, 11, 9, 10, 0)


class Cursor:
    def __init__(self, last_ok):
        self.last_ok = last_ok
        self.source = None

    def execute(self, sql, args):
        self.source = args[0]

    def fetchone(self):
        return (self.last_ok.get(self.source),)


class Db:
    def __init__(self, last_ok):
        self.c = Cursor(last_ok)

    def cursor(self):
        return self.c


class ReputationCadenceTests(TestCase):
    def run_case(self, state, *, dnsbl=True):
        settings = {"disabled": set(), "dnsbl": dnsbl,
                    "abuseipdb_key": "k" * 80, "heavy_every_h": 6}
        with patch.object(rep, "SOURCES", ()), \
             patch.object(rep, "check_abuseipdb", return_value={
                 "45.238.170.70": {"denuncias": 2, "confianca": 10}}) as abuse, \
             patch.object(rep, "check_dnsbl", return_value=({}, {})) as dns, \
             patch.object(rep, "store"):
            listed, status = rep.run(CFG, PROFILE, settings, Db(state), now=NOW, log=lambda msg: None)
        return listed, status, abuse, dns

    def test_new_abuse_key_runs_even_when_dnsbl_was_checked_recently(self):
        listed, status, abuse, dns = self.run_case({
            "dnsbl_spamhaus_zen": NOW - timedelta(minutes=30),
            "abuseipdb": None})
        abuse.assert_called_once()
        dns.assert_not_called()
        self.assertEqual(status["abuseipdb"], (True, "", 3, 1))
        self.assertEqual(len(listed), 1)

    def test_abuse_does_not_run_hourly_when_dnsbl_fails(self):
        listed, status, abuse, dns = self.run_case({
            "dnsbl_spamhaus_zen": None,
            "abuseipdb": NOW - timedelta(minutes=30)}, dnsbl=False)
        abuse.assert_not_called()
        self.assertNotIn("abuseipdb", status)
        self.assertEqual(listed, [])

    def test_abuse_reruns_at_its_own_interval(self):
        _, status, abuse, _ = self.run_case({
            "dnsbl_spamhaus_zen": NOW - timedelta(minutes=30),
            "abuseipdb": NOW - timedelta(hours=6)}, dnsbl=False)
        abuse.assert_called_once()
        self.assertEqual(status["abuseipdb"][0], True)


if __name__ == "__main__":
    import unittest
    unittest.main()
