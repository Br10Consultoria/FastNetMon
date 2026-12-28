"""Status / Eventos recentes: NAT por contadores de portas, não PPS e Mbps."""
from datetime import datetime
import json
import unittest
from unittest.mock import Mock

from fmn_filters.admin.db import Store


class StatusNatMetricsTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(conn_factory=lambda: None)
        self.calls = []

        def query(sql, params=(), **kw):
            self.calls.append((sql, params))
            stamp = datetime(2026, 12, 21, 20, 27)
            return [
                (stamp, "NAT taxa de alocacao de portas", "warning",
                 "out", "100.64.64.132", "100.64.64.132",
                 1399.0, 1.1, "nat",
                 json.dumps({"allocs_per_min": 7200, "active_ports": 18600,
                             "evidence_type":"a10_nat_operational"})),
                (stamp, "NAT portas ativas por assinante", "warning",
                 "out", "100.64.64.92", "100.64.64.92",
                 119.0, 0.2, "nat",
                 json.dumps({"allocs_per_min": 160, "active_ports": 24000})),
                (stamp, "IN UDP volumetrico", "high",
                 "in", "45.238.170.70", "", 40000.0, 240.0, "flow", "{}"),
            ][:params[0]]
        self.store._q = query

    def test_nat_counts_from_details_not_generic_rates(self):
        rows = self.store.recent_events()
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["detection"], "nat")
        self.assertEqual(rows[0]["allocs_per_min"], 7200)
        self.assertEqual(rows[0]["active_ports"], 18600)
        # PPS e Mbps enriquecidos continuam disponíveis no banco,
        # mas o template NAT deve escolher as métricas operacionais.
        self.assertEqual(rows[0]["pps"], 1399.0)
        self.assertEqual(rows[0]["mbps"], 1.1)
        self.assertEqual(rows[1]["active_ports"], 24000)
        self.assertEqual(rows[2]["detection"], "flow")
        self.assertIsNone(rows[2]["allocs_per_min"])
        self.assertIsNone(rows[2]["active_ports"])
        self.assertEqual(rows[2]["pps"], 40000.0)
        self.assertIn("SELECT ", self.calls[0][0])
        self.assertIn("details", self.calls[0][0])
        self.assertIn("detection", self.calls[0][0])
        self.assertNotIn("UPDATE ", self.calls[0][0])

    def test_invalid_or_missing_counters_are_unknown_never_zero(self):
        self.assertEqual(self.store._nat_count({"allocs_per_min": 0},"allocs_per_min"), 0)
        self.assertEqual(self.store._nat_count({"active_ports": "20000"},"active_ports"), 20000)
        for bad in (None, True, False, -10, 12.3, "12,3", "-2", "20e3"):
            with self.subTest(bad=bad):
                self.assertIsNone(self.store._nat_count({"active_ports": bad},"active_ports"))
        self.assertIsNone(self.store._nat_count({},"active_ports"))
        self.assertIsNone(self.store._nat_count([],"active_ports"))

    def test_c2_status_uses_contact_metrics_not_placeholder_rates(self):
        stamp = datetime(2026, 12, 28, 14, 20)
        self.store._q = lambda sql, params: [
            (stamp, "C2/botnet: contato", "warning", "out", "45.238.171.3", "45.238.171.3",
             0, 0, "c2", json.dumps({"fluxos": 3, "bytes": 123456.0, "remote_ip": "8.8.8.8"})),
            (stamp, "C2/botnet: contato", "warning", "out", "45.238.171.3", "",
             0, 0, "c2", "{broken")]
        rows = self.store.recent_events()
        self.assertEqual(rows[0]["c2_flows"], 3)
        self.assertEqual(rows[0]["c2_bytes"], 123456)
        self.assertEqual(rows[0]["c2_remote"], "8.8.8.8")
        self.assertIsNone(rows[1]["c2_bytes"])
        self.assertIsNone(rows[1]["c2_flows"])

    def test_invalid_nat_json_does_not_crash_status(self):
        stamp = datetime(2026, 12, 21, 20, 27)
        def query(sql, params):
            return [(stamp,"NAT portas ativas por assinante", "warning",
                     "out", "100.64.64.92", "100.64.64.92",
                     119.0,0.2,"nat","{broken")]
        self.store._q = query
        data = self.store.recent_events()
        self.assertIsNone(data[0]["active_ports"])
        self.assertIsNone(data[0]["allocs_per_min"])
        self.assertEqual(data[0]["detection"], "nat")


if __name__ == "__main__":
    unittest.main()
