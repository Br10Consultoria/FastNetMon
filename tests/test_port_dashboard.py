import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"grafana"))
from build_port_investigation import build
class Tests(unittest.TestCase):
    def test_dialects(self):
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]},"transit_customers":[{"name":"Cliente","asn":268341,"cidrs":["45.238.170.0/23"]}]}
        profile={"protected_cidrs":[]}
        for ch in (False,True):
            d=build(ch,cfg,profile)
            self.assertEqual(len(d["panels"]),12)
            self.assertEqual([p["type"] for p in d["panels"]],["timeseries","timeseries","table","table","table","table","timeseries","table","timeseries","table","table","table"])
            self.assertEqual(len({p["id"] for p in d["panels"]}),12)
            for idx,table in ((6,"orby_scan_findings"),(7,"orby_scan_findings"),(8,"orby_udp_findings"),(9,"orby_udp_findings")):
                self.assertIn("FROM "+table+" WHERE",d["panels"][idx]["targets"][0]["rawSql"])
                self.assertEqual(d["panels"][idx]["datasource"]["uid"],"orbyflow-mysql")
            self.assertEqual(d["panels"][0]["datasource"]["uid"],"orbyflow-clickhouse" if ch else "orbyflow-mysql")
            self.assertEqual(d["panels"][-1]["datasource"]["uid"],"orbyflow-mysql")
            self.assertIn("FROM orby_scan_windows WHERE",d["panels"][10]["targets"][0]["rawSql"])
            self.assertIn("FROM orby_udp_windows WHERE",d["panels"][11]["targets"][0]["rawSql"])
            for idx,proto in ((6,"tcp"),(7,"tcp"),(8,"udp"),(9,"udp")):
                q=d["panels"][idx]["targets"][0]["rawSql"]
                self.assertIn("${sentido:sqlstring}",q)
                self.assertIn("${src_ip:sqlstring}",q)
                self.assertIn("${dst_ip:sqlstring}",q)
                self.assertIn("${porta:sqlstring}",q)
                self.assertIn("${iface:sqlstring}",q)
                self.assertIn("${proto:sqlstring}='"+proto+"'",q)
                self.assertIn("JSON_SEARCH(detail",q)
                self.assertIn("JSON_CONTAINS(detail",q)

            self.assertIn("netflow_direction=1",d["panels"][0]["targets"][0]["rawSql"])
            for idx in (6,8):
                sql=d["panels"][idx]["targets"][0]["rawSql"]
                self.assertIn("TIMESTAMPDIFF(SECOND",sql)
                self.assertIn("GROUP BY bucket_end,metric ORDER BY time,metric",sql)
                self.assertNotIn("$__timeGroupAlias",sql)
                self.assertIn("${porta:sqlstring}",sql)
                self.assertIn("${proto:sqlstring}",sql)
                self.assertIn("${sentido:sqlstring}",sql)

            for idx in (6,7,8,9):
                self.assertIn("filtros aplicados",d["panels"][idx]["title"])
            for idx in (10,11):
                self.assertIn("Cobertura do detector",d["panels"][idx]["title"])

            for idx in (6,7,8,9):
                sql=d["panels"][idx]["targets"][0]["rawSql"]
                self.assertIn("CONVERT(kind USING utf8mb4) COLLATE utf8mb4_unicode_ci",sql)
                self.assertIn("CONVERT(direction USING utf8mb4) COLLATE utf8mb4_unicode_ci",sql)
                self.assertIn("_utf8mb4'Possível scan horizontal",sql)
                self.assertNotIn("ELSE kind END",sql)

    def test_ip_filters_and_utc(self):
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]},"transit_customers":[{"name":"Cliente","asn":268341,"cidrs":["45.238.170.0/23"]}]}
        d=build(False,cfg,{"protected_cidrs":[]})
        q=d["panels"][0]["targets"][0]["rawSql"]
        for name in ("src_ip","dst_ip","iface"):
            self.assertIn("${"+name+":sqlstring}",q)
        self.assertIn("TIMESTAMPADD(SECOND,$__unixEpochFrom()",q)
        self.assertNotIn("$__timeFilter(bucket_utc)",q)
