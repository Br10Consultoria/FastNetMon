import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "grafana"))
import build_transit_networks as tr


class TransitDashboardTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {"source": "huawei", "observation_ifindexes": {"in": [175], "out": [207]},
                    "ipv6_protected_cidrs": ["2804:1968:8000::/33"],
                    "transit_customers": [{"name": "A, : ' teste", "asn": 61793,
                                           "cidrs": ["201.130.28.0/23", "2804:1968::/33"]}]}
        self.profile = {"protected_cidrs": ["201.130.30.0/23"]}

    def test_both_dialects(self):
        for ch in (False, True):
            dash = tr.build(ch, self.cfg, self.profile)
            self.assertEqual(dash["uid"], "orbyflow-redes-bgp")
            self.assertEqual(len(dash["panels"]), 4)
            self.assertEqual([v["name"] for v in dash["templating"]["list"]], ["rede", "familia"])
            for p in dash["panels"]:
                sql = p["targets"][0]["rawSql"]
                self.assertIn("p.source='huawei'", sql)
                self.assertIn("p.input_if IN (175)" if p["title"].startswith("Download") else "p.output_if IN (207)", sql)
                self.assertIn("p.netflow_direction=0" if p["title"].startswith("Download") else "p.netflow_direction=1", sql)
                self.assertIn("isIPAddressInRange" if ch else "INET6_ATON", sql)
                self.assertIn("${rede:sqlstring}", sql)
                self.assertIn("${familia:sqlstring}", sql)
                self.assertNotIn("A, : ' teste", sql)
                self.assertIn("gid<>'none'", sql)
                self.assertIn("INTERVAL 3 MINUTE", sql)
                if p["type"] == "timeseries":
                    self.assertIn("*8/60", sql)
                    self.assertNotIn("$__interval_s", sql)

    def test_asn_dashboard_and_colors(self):
        self.cfg["own_asn_prefixes"] = [{"asn": 61793, "cidrs": ["201.130.30.0/23", "2804:1968:8000::/33"]}]
        for ch in (False, True):
            dash = tr.build(ch, self.cfg, self.profile, by_asn=True)
            self.assertEqual(dash["uid"], "orbyflow-asns-monitorados")
            self.assertEqual(len(dash["panels"]), 4)
            self.assertEqual(tr.consolidated_asns(self.cfg, self.profile),
                             [("AS61793", ["201.130.28.0/22", "2804:1968::/32"])])
            series = [p for p in dash["panels"] if p["type"] == "timeseries"]
            self.assertEqual(series[0]["fieldConfig"]["overrides"], series[1]["fieldConfig"]["overrides"])
            self.assertEqual(series[0]["fieldConfig"]["overrides"][0]["matcher"]["options"], "AS61793")
        self.cfg["transit_customers"][0]["name"] = "Cliente AS61793"
        self.assertEqual(tr.groups_for(self.cfg, self.profile)[1][0], "Cliente AS61793")

    def test_unconfigured_no_queries(self):
        self.cfg["observation_ifindexes"]["in"] = []
        dash = tr.build(True, self.cfg, self.profile)
        self.assertEqual(dash["panels"][0]["type"], "text")
        self.assertNotIn("targets", dash["panels"][0])

    def test_overlap_rejected(self):
        self.cfg["transit_customers"][0]["cidrs"] = ["201.130.28.0/22"]
        with self.assertRaises(ValueError):
            tr.build(True, self.cfg, self.profile)
