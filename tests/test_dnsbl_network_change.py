"""Garante primeira varredura DNSBL real depois de cadastrar ou alterar rede."""
import copy
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from fmn_filters import reputation as rep
from fmn_filters.admin.db import Store

ROOT = Path(__file__).resolve().parents[1]


class DnsblScopeRefreshTests(TestCase):
    def test_empty_scope_does_not_consume_dnsbl_or_abuse_quota(self):
        cfg = copy.deepcopy(json.loads((ROOT / "rules/bidir.example.json").read_text()))
        cfg.update(enabled=False, source="none", asns=[], a10_sources=[],
                   ipv6_protected_cidrs=[], extra_infrastructure_cidrs=[],
                   observation_ifindexes={"in": [], "out": []})
        profile = json.loads((ROOT / "rules/cgnat-profiles.empty.json").read_text())
        settings = {"disabled": set(), "dnsbl": True, "abuseipdb_key": "k" * 80, "heavy_every_h": 6}
        with patch.object(rep, "SOURCES", ()), \
             patch.object(rep, "check_dnsbl") as dnsbl, \
             patch.object(rep, "check_abuseipdb") as abuse:
            listings, status = rep.run(cfg, profile, settings, db=None, log=lambda *_: None)
        self.assertEqual(listings, [])
        self.assertEqual(status, {})
        dnsbl.assert_not_called()
        abuse.assert_not_called()

    def test_last_ok_of_zero_entry_dnsbl_is_not_valid_for_new_scope(self):
        cursor = Mock()
        cursor.fetchone.return_value = None
        self.assertIsNone(rep.last_ok(cursor, "dnsbl_spamhaus_zen", require_entries=True))
        sql, params = cursor.execute.call_args.args
        self.assertIn("entries>0", sql)
        self.assertEqual(params, ("dnsbl_spamhaus_zen",))

    def test_admin_invalidates_only_scope_dependent_last_ok(self):
        saved = {}
        store = Store()
        def fake_q(sql, params=(), one=False, fetch=True):
            saved.update(sql=sql, params=params, fetch=fetch)
            return 5
        store._q = fake_q
        self.assertEqual(store.invalidate_reputation_cidr_check(), 5)
        self.assertIn("SET last_ok=NULL", saved["sql"])
        self.assertIn("source='abuseipdb'", saved["sql"])
        self.assertIn("LEFT(source,6)='dnsbl_'", saved["sql"])
        self.assertNotIn("DELETE", saved["sql"])
        self.assertFalse(saved["fetch"])

    def test_admin_route_invalidates_on_public_block_change(self):
        src = (ROOT / "src/fmn_filters/admin/app.py").read_text()
        self.assertIn('set(new_prof["protected_cidrs"]) != set(profile["protected_cidrs"])', src)
        self.assertIn("store.invalidate_reputation_cidr_check()", src)
        grant = (ROOT / "scripts/setup-reputation.sh").read_text()
        self.assertIn("GRANT UPDATE (last_ok) ON orbymon.orby_reputation_sources", grant)


if __name__ == "__main__":
    import unittest
    unittest.main()
