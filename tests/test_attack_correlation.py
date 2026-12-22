import unittest
from datetime import datetime, timedelta

from fmn_filters.attack_correlation import correlate


class Cursor:
    def __init__(self, tables=None, broken=()):
        self.tables = tables or {}
        self.broken = set(broken)
        self.calls = []
        self.result = []

    def execute(self, sql, args):
        self.calls.append((sql, args))
        for name in self.broken:
            if name in sql:
                raise RuntimeError("simulated missing source")
        self.result = next((rows for table, rows in self.tables.items() if table in sql), [])

    def fetchall(self):
        return self.result


class LongCursor(Cursor):
    """Falso banco que diferencia estados e achados para 6/24 horas."""
    def __init__(self, states=None, findings=None):
        super().__init__()
        self.states = states or {}
        self.findings = findings or {}

    def execute(self, sql, args):
        self.calls.append((sql, args))
        if "FROM orby_behavior_long_windows" in sql:
            self.result = self.states.get(args[0], [])
        elif "FROM orby_behavior_long_findings" in sql:
            self.result = self.findings.get(args[0], [])
        else:
            self.result = []


class Tests(unittest.TestCase):
    def setUp(self):
        end = datetime(2026, 12, 21, 12, 10)
        self.key = dict(start=end-timedelta(minutes=10), end=end,
                        entity="192.0.2.10", direction="out",
                        protocol="tcp", entity_col="local_ip")
        self.attack = dict(detection="flow", severity="high")

    def test_outbound_f4_and_scan_correlate_without_confirming_attack(self):
        c = Cursor({"orby_scan_findings": [
            (self.key["end"], "horizontal", "22", 29, 1, 90)]})
        private = {**self.key, "entity": "100.80.6.13", "entity_col": "subscriber_ip"}
        r = correlate(c, private, self.attack)
        self.assertTrue(r["corroborated"])
        self.assertEqual(r["verdict"], "investigacao_humana")
        self.assertIn("priorizar revisão", r["assessment"])
        self.assertTrue(any("src_ip=%s" in sql and "direction=%s" in sql
                            for sql, args in c.calls))

    def test_shared_public_ip_scan_cannot_be_ascribed_to_one_subscriber(self):
        c = Cursor({"orby_scan_findings": [
            (self.key["end"], "horizontal", "23", 31, 1, 100)]})
        r = correlate(c, self.key, self.attack)
        self.assertFalse(r["corroborated"])
        self.assertIn("sem atribuição de assinante", r["assessment"])

    def test_inbound_is_target_never_scanner_origin(self):
        k = {**self.key, "direction": "in"}
        c = Cursor()
        correlate(c, k, self.attack)
        scans = [sql for sql, args in c.calls if "orby_scan_findings" in sql]
        self.assertTrue(scans)
        self.assertIn("kind='vertical' AND target_key=%s", scans[0])
        self.assertNotIn("src_ip=%s", scans[0])
        self.assertTrue(any("target_ip=%s" in sql for sql, args in c.calls))

    def test_c2_alone_does_not_raise_an_attack_verdict(self):
        c = Cursor({"orby_threat_hits": [
            ("203.0.113.2", "Mozi", self.key["start"], self.key["end"])]})
        r = correlate(c, self.key, dict(detection="c2", severity="critical"))
        self.assertFalse(r["corroborated"])
        self.assertEqual(r["verdict"], "investigacao_humana")
        self.assertEqual(len(r["signals"]), 1)
        self.assertIn("Sem corroboração", r["assessment"])

    def test_public_ip_is_not_subscriber_identity(self):
        r = correlate(Cursor(), self.key, self.attack)
        self.assertTrue(any("pode ser compartilhado" in x for x in r["limitations"]))

    def test_private_ip_uses_private_c2_lookup(self):
        k = {**self.key, "entity_col": "subscriber_ip", "entity": "100.80.6.13"}
        c = Cursor()
        correlate(c, k, self.attack)
        c2 = [sql for sql, args in c.calls if "orby_threat_hits" in sql]
        self.assertEqual(len(c2), 1)
        self.assertIn("cpe_ip=%s", c2[0])
        self.assertNotIn("public_ip=%s", c2[0])

    def test_inbound_behavior_matches_target_and_hour_without_confirming(self):
        k = {**self.key, "entity": "187.87.201.139", "direction": "in"}
        bucket = datetime(2026, 12, 21, 12, 0)
        c = Cursor({
            "orby_behavior_windows": [(1,)],
            "orby_behavior_findings": [(bucket, "tcp", "distributed", 3389, 20, 6, 94)],
        })
        result = correlate(c, k, self.attack)
        signals = [s for s in result["signals"] if s["family"] == "behavior"]
        self.assertEqual(len(signals), 1)
        self.assertIn("3389", signals[0]["detail"])
        self.assertIn("20 pares", signals[0]["detail"])
        self.assertFalse(result["corroborated"])
        self.assertEqual(result["verdict"], "investigacao_humana")
        sql, args = next((sql, args) for sql, args in c.calls if "FROM orby_behavior_findings" in sql)
        self.assertIn("direction=%s AND ip=%s AND protocol=%s", sql)
        self.assertEqual(args[2:], ("in", "187.87.201.139", "tcp"))
        self.assertIn("LIMIT 11", sql)

    def test_partner_public_behavior_never_attributed_to_subscriber(self):
        k = {**self.key, "entity": "45.238.171.6", "direction": "out"}
        c = Cursor({
            "orby_behavior_windows": [(1,)],
            "orby_behavior_findings": [(datetime(2026, 12, 21, 12), "tcp", "persistent", 22, 30, 3, 44)],
        })
        result = correlate(c, k, self.attack)
        self.assertTrue(any(s["family"] == "behavior" for s in result["signals"]))
        self.assertFalse(result["corroborated"])
        self.assertTrue(any("mapeamento NAT" in s for s in result["limitations"]))

    def test_private_subscriber_skips_public_behavior_without_nat_mapping(self):
        k = {**self.key, "entity": "100.80.6.13", "entity_col": "subscriber_ip"}
        c = Cursor({
            "orby_behavior_windows": [(1,)],
            "orby_behavior_findings": [(datetime(2026, 12, 21, 12), "tcp", "persistent", 22, 30, 3, 44)],
        })
        result = correlate(c, k, self.attack)
        self.assertFalse(any("orby_behavior_findings" in sql for sql, _ in c.calls))
        self.assertFalse(any(s["family"] == "behavior" for s in result["signals"]))
        self.assertTrue(any("sem correspondencia NAT" in s for s in result["limitations"]))

    def test_behavior_unavailable_is_unknown_not_clean(self):
        c = Cursor(broken=("orby_behavior_findings",))
        result = correlate(c, self.key, self.attack)
        self.assertIn("Achados comportamentais", result["missing"])
        self.assertIn("Cobertura comportamental: sem janelas horarias processadas", result["missing"])
        self.assertIn("fontes incompletas", result["assessment"])

    def test_long_6h_complete_and_24h_warming_are_observation_only(self):
        at = datetime(2026, 12, 21, 12)
        c = LongCursor(
            states={6: [(at, "complete", 6, "")],
                    24: [(at, "warming", 14, "Cobertura incompleta: 14/24 horas")]},
            findings={6: [("tcp", "distributed", 3389, 47, 36, 705,
                           '{"active_hours":6,"hourly_qualified":6,"low_volume":false}')]})
        key = {**self.key, "entity": "187.87.201.139", "direction": "in"}
        result = correlate(c, key, {"detection": "c2", "severity": "critical"})
        self.assertFalse(result["corroborated"])
        self.assertEqual(result["verdict"], "investigacao_humana")
        self.assertEqual([h["state"] for h in result["long_history"]], ["complete", "warming"])
        self.assertEqual(len(result["long_history"][0]["findings"]), 1)
        self.assertEqual(result["long_history"][0]["findings"][0]["qualified_hours"], 6)
        self.assertEqual(result["long_history"][0]["findings"][0]["peers"], 47)
        self.assertEqual(result["long_history"][1]["findings"], [])
        self.assertTrue(any("6/24h" in x for x in result["limitations"]))
        sql, args = next((sql, args) for sql, args in c.calls
                         if "FROM orby_behavior_long_findings" in sql)
        self.assertIn("bucket_end=%s AND direction=%s AND ip=%s AND protocol=%s", sql)
        self.assertEqual(args, (6, at, "in", "187.87.201.139", "tcp"))
        self.assertEqual(len([1 for sql, _ in c.calls
                              if "FROM orby_behavior_long_findings" in sql]), 1)

    def test_long_24h_complete_succeeds_when_6h_window_absent(self):
        at = datetime(2026, 12, 21, 12)
        c = LongCursor(
            states={24: [(at, "complete", 24, "")]},
            findings={24: [("tcp", "persistent", 22, 83, 16, 94,
                            '{"active_hours":10,"hourly_qualified":2,"low_volume":false}')]})
        result = correlate(c, self.key, self.attack)
        self.assertEqual([h["state"] for h in result["long_history"]], ["absent", "complete"])
        self.assertEqual(result["long_history"][1]["findings"][0]["active_hours"], 10)
        self.assertFalse(result["corroborated"])

    def test_long_history_does_not_lookup_private_subscriber(self):
        k = {**self.key, "entity": "100.80.6.13", "entity_col": "subscriber_ip"}
        c = LongCursor(states={6: [(self.key["end"], "complete", 6, "")]})
        result = correlate(c, k, self.attack)
        self.assertEqual(result["long_history"], [])
        self.assertFalse(any("orby_behavior_long_" in sql for sql, _ in c.calls))

    def test_inbound_service_port_is_matched_in_hour_and_long_history(self):
        at = datetime(2026, 12, 21, 12)
        k = {**self.key, "entity": "187.87.201.139", "direction": "in",
             "local_port": 3389, "remote_port": 0}
        c = LongCursor(
            states={6: [(at, "complete", 6, "")]},
            findings={6: [("tcp", "distributed", 3389, 47, 36, 705,
                           '{"active_hours":6,"hourly_qualified":6,"low_volume":false}')]})
        correlate(c, k, self.attack)
        hourly = [(sql, args) for sql, args in c.calls if "FROM orby_behavior_findings" in sql]
        long = [(sql, args) for sql, args in c.calls if "FROM orby_behavior_long_findings" in sql]
        self.assertIn("AND protocol=%s AND port=%s", hourly[0][0])
        self.assertEqual(hourly[0][1][-2:], ("tcp", 3389))
        self.assertIn("AND protocol=%s AND port=%s", long[0][0])
        self.assertEqual(long[0][1][-2:], ("tcp", 3389))

    def test_outbound_port_uses_remote_service_not_source_nat_port(self):
        at = datetime(2026, 12, 21, 12)
        k = {**self.key, "entity": "45.238.171.6", "direction": "out",
             "local_port": 50321, "remote_port": 22}
        c = LongCursor(states={6: [(at, "complete", 6, "")]})
        correlate(c, k, self.attack)
        hourly = next((sql, args) for sql, args in c.calls
                      if "FROM orby_behavior_findings" in sql)
        long = next((sql, args) for sql, args in c.calls
                    if "FROM orby_behavior_long_findings" in sql)
        self.assertEqual(hourly[1][-1], 22)
        self.assertEqual(long[1][-1], 22)
        self.assertNotIn(50321, hourly[1])
        self.assertNotIn(50321, long[1])

    def test_long_warming_or_policy_does_not_read_findings(self):
        at = datetime(2026, 12, 21, 12)
        c = LongCursor(
            states={6: [(at, "policy", 6, "Politica alterada")],
                    24: [(at, "warming", 14, "Faltam horas")]},
            findings={6: [("tcp", "persistent", 22, 83, 16, 94,
                           '{"active_hours":6,"hourly_qualified":6,"low_volume":false}')]})
        result = correlate(c, self.key, self.attack)
        self.assertEqual([h["findings"] for h in result["long_history"]], [[], []])
        self.assertFalse(any("FROM orby_behavior_long_findings" in sql for sql, _ in c.calls))

    def test_long_malformed_detail_is_incomplete_not_high_confidence(self):
        at = datetime(2026, 12, 21, 12)
        c = LongCursor(
            states={6: [(at, "complete", 6, "")]},
            findings={6: [("tcp", "persistent", 22, 83, 16, 94, "not valid json")]})
        result = correlate(c, self.key, self.attack)
        self.assertFalse(result["corroborated"])
        self.assertEqual(result["long_history"][0]["findings"], [])
        self.assertIn("Historico comportamental 6h: detalhe de achado invalido", result["missing"])

    def test_long_queries_are_time_bounded_and_do_not_look_days_ahead(self):
        c = LongCursor()
        correlate(c, self.key, self.attack)
        coverage = [(sql, args) for sql, args in c.calls
                    if "FROM orby_behavior_long_windows" in sql]
        self.assertEqual(len(coverage), 2)
        for sql, args in coverage:
            self.assertIn("ORDER BY bucket_end DESC LIMIT 1", sql)
            self.assertEqual(args[1], self.key["start"]-timedelta(minutes=10))
            self.assertEqual(args[2], self.key["end"]+timedelta(minutes=70))

    def test_source_failure_is_incomplete_not_clean(self):
        r = correlate(Cursor(broken=("orby_scan_findings",)), self.key, self.attack)
        self.assertIn("fontes incompletas", r["assessment"])
        self.assertIn("Varreduras TCP", r["missing"])

    def test_protocol_filter_does_not_count_udp_scans_as_tcp(self):
        c = Cursor({"orby_udp_findings": [(self.key["end"], "horizontal", "53", 30, 1, 75)]})
        r = correlate(c, self.key, self.attack)
        self.assertFalse(r["corroborated"])
        self.assertFalse(any("orby_udp_findings" in sql for sql, args in c.calls))

    def test_c2_time_range_remains_bounded(self):
        c = Cursor()
        correlate(c, self.key, self.attack)
        sql, args = next((sql, args) for sql, args in c.calls if "orby_threat_hits" in sql)
        self.assertIn("LIMIT 11", sql)
        self.assertEqual(args[1], self.key["start"]-timedelta(minutes=10))
        self.assertEqual(args[2], self.key["end"]+timedelta(minutes=10))


if __name__ == "__main__":
    unittest.main()
