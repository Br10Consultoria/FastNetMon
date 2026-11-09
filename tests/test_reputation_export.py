"""Teste dos filtros, exportacao autenticada e configuracao DNSBL Spamhaus DQS."""
from datetime import datetime
from ipaddress import ip_network
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch
import csv
import io
import json

from fmn_filters import reputation as rep
from fmn_filters.admin.db import Store
from fmn_filters.admin.reputation_view import (
    parse_filters, match_block, group_listings, csv_export, public_query_filters
)

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {"dnsbl_barracuda", "dnsbl_spamhaus_zen", "abuseipdb"}


def record(entry, source, label, removed=False):
    return dict(
        entry=entry, source=source, lista=label, categoria="spam", scope="dedicated",
        pool="", desde=datetime(2026, 11, 1), visto=datetime(2026, 11, 9),
        saiu=datetime(2026, 11, 9) if removed else None, remocao="", detail="{}"
    )


class ReputationExportTests(TestCase):
    def test_parse_source_state_cidr_and_period(self):
        f = parse_filters({"fonte": "dnsbl_barracuda", "estado": "todos",
                           "bloco": "187.87.200.50", "de": "2026-11-01",
                           "ate": "2026-11-09"}, SOURCES)
        self.assertEqual(f["bloco"], "187.87.200.50/32")
        self.assertEqual(f["ate_utc_exclusivo"], datetime(2026, 11, 10))
        self.assertEqual(f["estado"], "todos")
        self.assertNotIn("rede", public_query_filters(f))

    def test_invalid_filters_rejected(self):
        for values in ({"fonte": "SQL'--"}, {"estado": "apagados"},
                       {"bloco": "whatever"}, {"de": "2026-11-99"},
                       {"de": "2026-11-09", "ate": "2026-10-01"}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                parse_filters(values, SOURCES)

    def test_cidr_overlap_includes_supernet_listings(self):
        f = parse_filters({"bloco": "187.87.192.0/20"}, SOURCES)
        self.assertTrue(match_block(record("187.87.200.50", "dnsbl_barracuda", "Barracuda"), f))
        self.assertTrue(match_block(record("187.87.0.0/16", "dnsbl_barracuda", "Barracuda"), f))
        self.assertFalse(match_block(record("198.51.100.2", "dnsbl_barracuda", "Barracuda"), f))

    def test_export_unique_ips_bom_excel_safe(self):
        data = [
            record("187.87.200.50", "dnsbl_barracuda", "Barracuda"),
            record("187.87.200.50", "dnsbl_spamhaus_zen", "Spamhaus ZEN"),
            record("187.87.206.21", "abuseipdb", "=evil formula"),
        ]
        data[2]["categoria"] = "=evil formula"
        groups = group_listings(data)
        self.assertEqual(len(groups), 2)
        text = csv_export(groups)
        self.assertTrue(text.startswith("\ufeff"))
        rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff")), delimiter=";"))
        self.assertEqual(len(rows), 3)
        self.assertIn("Barracuda | Spamhaus ZEN", rows[1])
        self.assertEqual(rows[1][5], "2")
        self.assertTrue(rows[2][6].startswith("'=evil"))

    def test_store_filter_uses_parameterized_source_and_dates(self):
        store = Store()
        captured = {}
        def query(sql, params=(), **kwargs):
            captured["sql"], captured["params"] = sql, params
            return [("187.87.200.50", "dnsbl_barracuda", "Barracuda", "spam", "dedicated",
                     "", datetime(2026, 11, 1), datetime(2026, 11, 9), None, "", "{}")]
        store._q = query
        flt = parse_filters({"fonte": "dnsbl_barracuda", "estado": "ativos",
                             "de": "2026-11-01", "ate": "2026-11-09"}, SOURCES)
        result = store.reputation_records(flt)
        self.assertEqual(len(result), 1)
        self.assertIn("source=%s", captured["sql"])
        self.assertNotIn("dnsbl_barracuda", captured["sql"])
        self.assertIn("COALESCE(removed_at,last_seen)>=%s", captured["sql"])
        self.assertNotIn("LIMIT 500", captured["sql"])

    def test_dqs_zone_is_optional_and_does_not_replace_other_dnsbl(self):
        cfg = json.loads((ROOT / "rules/bidir.example.json").read_text())
        profile = json.loads((ROOT / "rules/cgnat-profiles.a10.json").read_text())
        settings = {
            "disabled": {s.name for s in rep.SOURCES}, "dnsbl": True,
            "heavy_every_h": 6, "abuseipdb_key": "",
            "spamhaus_dqs_key": "A" * 26
        }
        seen = []
        def fake_dns(addresses, lists, resolver):
            seen.extend(lists)
            return {}, {}
        with patch.object(rep, "check_dnsbl", side_effect=fake_dns):
            rep.run(cfg, profile, settings, db=None, log=lambda *_: None)
        names = {item.name: item.zone for item in seen}
        self.assertEqual(names["dnsbl_spamhaus_zen"], "A" * 26 + ".zen.dq.spamhaus.net")
        self.assertEqual(names["dnsbl_barracuda"], "b.barracudacentral.org")
        self.assertEqual(rep.settings_from_env({"SPAMHAUS_DQS_KEY": "B" * 26})["spamhaus_dqs_key"], "B" * 26)

    def test_admin_exports_are_protected_by_session(self):
        from fmn_filters.admin.app import create_app
        # O endpoint passa pela protecao global de login (incluindo 2FA).
        # Sem credenciais, nenhuma linha pode ser acessada.
        with patch("fmn_filters.admin.app._secret_key", return_value=b"testsecret" * 8):
            app = create_app(store=Mock(), config=Mock(), env={"ORBYMON_ADMIN_TESTING": "1"})
        r = app.test_client().get("/reputacao/exportar.csv")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])


if __name__ == "__main__":
    import unittest
    unittest.main()
