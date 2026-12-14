import unittest,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
    def test_both_backends_and_filters(self):
        for folder in ("dashboards","dashboards-clickhouse"):
            d=json.loads((ROOT/"grafana"/folder/"orbyflow-cgnat-investigacao.json").read_text())
            self.assertEqual(d["time"]["from"],"now-1h")
            self.assertEqual(len({p["id"] for p in d["panels"]}),len(d["panels"]))
            q=[t["rawSql"] for p in d["panels"] for t in p.get("targets",[])]
            self.assertTrue(any("orby_cgnat_window_status" in s for s in q))
            self.assertTrue(any("orby_cgnat_signal_summary" in s for s in q))
            for s in q:
                self.assertNotIn("orby_cgnat_outbound_windows",s)
                self.assertNotIn("src_port",s)
                if "orby_cgnat_signal_summary" in s:
                    self.assertIn("$__unixEpochFrom()",s)
                    self.assertIn("${ip:sqlstring}",s)
            ds=d["panels"][1]["datasource"]["uid"]
            self.assertEqual(ds,"orbyflow-clickhouse" if folder.endswith("clickhouse") else "orbyflow-mysql")
