import unittest
from fmn_filters.quick_analysis import PRESETS, choices, selected, compile_for_ip


class QuickFilterTests(unittest.TestCase):
    def test_ready_filters_are_reusable(self):
        self.assertGreaterEqual(len(PRESETS), 10)
        ids = [p[0] for p in PRESETS]
        self.assertEqual(len(ids), len(set(ids)))
        for entry in choices([]):
            self.assertIn("{ip}", entry["expr"])
            expr = compile_for_ip(entry["expr"], "45.238.171.120")
            self.assertIn("45.238.171.120", expr)
            self.assertNotIn("{ip}", expr)

    def test_ipv6_and_source_position(self):
        self.assertEqual(compile_for_ip("src ip {ip} and proto tcp", "2001:db8::1"),
                         "src ip 2001:db8::1 and proto tcp")
        self.assertEqual(compile_for_ip("@src_rede and proto tcp", "192.0.2.1", "src"),
                         "(@src_rede and proto tcp) and src ip 192.0.2.1")
        self.assertEqual(compile_for_ip("@dst_pools", "192.0.2.1", "dst"),
                         "(@dst_pools) and dst ip 192.0.2.1")

    def test_saved_filter_can_be_chosen(self):
        saved = [{"id": 42, "name": "Meu SSH", "expr": "src ip {ip} and dst port 22",
                  "description": "Teste", "category": "Meus filtros", "builtin": 0}]
        entry = selected("s:42", saved)
        self.assertEqual(entry["name"], "Meu SSH")
        self.assertIn("src ip 192.0.2.9", compile_for_ip(entry["expr"], "192.0.2.9"))
        self.assertEqual(selected("p:tcp-9200", saved)["mode"], "dstip")

    def test_reject_invalid_ip_selection_and_param(self):
        for raw in ("", "192.0.2.999", "203.0.113.1;reboot", "192.0.2.1 or any"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                compile_for_ip("src ip {ip}", raw)
        with self.assertRaises(ValueError):
            selected("s:9999", [])
        with self.assertRaises(ValueError):
            compile_for_ip("proto tcp", "192.0.2.1", "wrong")
        with self.assertRaises(ValueError):
            compile_for_ip("dst ip {danger}", "192.0.2.1")
        with self.assertRaises(ValueError):
            compile_for_ip("ip {ip} and " + "a"*5000, "192.0.2.1")


if __name__ == "__main__":
    unittest.main()
