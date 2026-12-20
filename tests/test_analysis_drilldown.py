"""Links Grafana -> Admin: conversão UTC, validação e pré-preenchimento sem execução."""
import unittest
from pathlib import Path
from fmn_filters.admin.analysis_links import prefill

ROOT=Path(__file__).resolve().parents[1]

class TestAnalysisDrilldown(unittest.TestCase):
    def test_ip_src_and_custom_utc_period(self):
        p=prefill({"ip":"45.238.171.3","side":"src",
                   "from_ms":"1797793200000","to_ms":"1797795000000"})
        self.assertEqual(p["expr"],"src ip 45.238.171.3")
        self.assertEqual(p["period"],"custom")
        self.assertEqual(p["tz"],"UTC")
        self.assertEqual(p["start"],"2026-12-20 19:00:00")
        self.assertEqual(p["end"],"2026-12-20 19:30:00")
        self.assertEqual(p["mode"],"dstip")
        self.assertTrue(p["drilldown"])

    def test_port_and_protocol_link(self):
        p=prefill({"dst_port":"443","proto":"udp"})
        self.assertEqual(p["expr"],"proto udp and dst port 443")
        self.assertNotIn("period",p)
        p=prefill({"ip":"2001:db8::1","side":"dst","dst_port":"22","proto":"tcp"})
        self.assertEqual(p["expr"],"dst ip 2001:db8::1 and proto tcp and dst port 22")
        self.assertEqual(p["mode"],"srcip")

    def test_reject_invalid_ip_port_proto_side_and_time(self):
        bad=[
            {"ip":"1.1.1.1 or any"},
            {"ip":"1.1.1.1","side":"bad"},
            {"dst_port":"0"},
            {"dst_port":"65536"},
            {"dst_port":"22; DROP"},
            {"dst_port":"0x16"},
            {"dst_port":"443","proto":"any"},
            {"dst_port":"443","from_ms":"1797793200000"},
            {"dst_port":"443","from_ms":"1797795000000","to_ms":"1797793200000"},
            {"dst_port":"443","from_ms":"1797793200000","to_ms":"1797895000000"},
            {"dst_port":"443","from_ms":"abc","to_ms":"1797795000000"},
            {"proto":"tcp"},
        ]
        for q in bad:
            with self.subTest(q=q),self.assertRaises(ValueError):
                prefill(q)

    def test_empty_query_keeps_normal_form(self):
        self.assertEqual(prefill({}),{})
        self.assertEqual(prefill({"run":"1"}),{})

    def test_grafana_route_requires_click_to_execute(self):
        app=(ROOT/"src/fmn_filters/admin/app.py").read_text()
        template=(ROOT/"src/fmn_filters/admin/templates/analysis.html").read_text()
        self.assertIn("form.update(prefill(request.args))",app)
        self.assertIn('not form.get("drilldown")',app)
        self.assertIn("Consulta preparada a partir do Grafana",template)
        # run=1 faz parte dos links legados de filtros salvos e é legítimo.
        # A garantia de segurança é que o drilldown do Grafana não execute
        # consultas automaticamente, mesmo se alguém anexar run=1 na URL.
        self.assertIn("form.update(prefill(request.args))",app)
        self.assertIn('(f.get("run") and not form.get("drilldown"))',app)
        grafana=(ROOT/"grafana/build_port_investigation.py").read_text()
        self.assertIn("Preparar investigação no Admin",grafana)
        self.assertNotIn("run=1",grafana)
        self.assertIn("run=1",template)

if __name__ == "__main__":
    unittest.main()
