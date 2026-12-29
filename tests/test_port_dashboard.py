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
            self.assertEqual(len(d["panels"]),13)
            for key in ("src_class","dst_class","src_family","dst_family"):
                self.assertIn(key, [v["name"] for v in d["templating"]["list"]])
                for panel in d["panels"][:6]:
                    self.assertIn(key+":sqlstring",panel["targets"][0]["rawSql"])
            self.assertEqual([p["type"] for p in d["panels"]],["timeseries","timeseries","table","table","table","table","timeseries","table","timeseries","table","table","table","table"])
            self.assertEqual(len({p["id"] for p in d["panels"]}),13)
            for idx,table in ((6,"orby_scan_findings"),(7,"orby_scan_findings"),(8,"orby_udp_findings"),(9,"orby_udp_findings")):
                self.assertIn("FROM "+table+" WHERE",d["panels"][idx]["targets"][0]["rawSql"])
                self.assertEqual(d["panels"][idx]["datasource"]["uid"],"orbyflow-mysql")
            self.assertEqual(d["panels"][0]["datasource"]["uid"],"orbyflow-clickhouse" if ch else "orbyflow-mysql")
            self.assertEqual(d["panels"][-1]["datasource"]["uid"],"orbyflow-mysql")
            self.assertIn("FROM orby_scan_windows WHERE",d["panels"][11]["targets"][0]["rawSql"])
            self.assertIn("FROM orby_udp_windows WHERE",d["panels"][12]["targets"][0]["rawSql"])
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
            for idx in (11,12):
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

    def test_explicit_detector_states_without_hiding_errors(self):
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]},
             "transit_customers":[{"name":"Cliente","asn":268341,
                                   "cidrs":["45.238.170.0/23"]}]}
        d=build(False,cfg,{"protected_cidrs":[]})
        summary=d["panels"][10]
        self.assertIn("Estado dos detectores",summary["title"])
        self.assertEqual(summary["datasource"]["uid"],"orbyflow-mysql")
        sql=summary["targets"][0]["rawSql"]
        self.assertIn("Sem janela processada",sql)
        self.assertIn("Janelas processadas — sem sinais",sql)
        self.assertIn("Janelas processadas — com sinais",sql)
        self.assertIn("UNION ALL",sql)
        self.assertIn("SUM(observed_in+observed_out)",sql)
        self.assertNotIn("orby_scan_findings",sql)
        self.assertNotIn("orby_udp_findings",sql)
        self.assertFalse(d["editable"])
        self.assertIn("Sem linhas",d["panels"][9]["description"])

    def test_admin_drilldown_links_are_explicit_and_bounded(self):
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]},
             "transit_customers":[{"name":"Cliente","asn":268341,
                                   "cidrs":["45.238.170.0/23"]}]}
        profile={"protected_cidrs":[]}
        without=build(False,cfg,profile)
        self.assertFalse(any(p.get("fieldConfig",{}).get("overrides") and
            any(prop.get("id")=="links" for o in p["fieldConfig"]["overrides"]
                for prop in o.get("properties",[])) for p in without["panels"]))
        d=build(False,cfg,profile,"https://flow.example.net:8443")
        for index,field,fragment in ((2,"Porta","dst_port="),
                                     (3,"IP","side=src"),(4,"IP","side=dst")):
            overrides=d["panels"][index]["fieldConfig"]["overrides"]
            urls=[p["value"][0]["url"] for o in overrides
                  if o["matcher"]["options"]==field
                  for p in o["properties"] if p["id"]=="links"]
            self.assertEqual(len(urls),1)
            self.assertIn(fragment,urls[0])
            self.assertIn("from_ms=${__from}",urls[0])
            self.assertIn("to_ms=${__to}",urls[0])
            self.assertIn("https://flow.example.net:8443/analise?",urls[0])
            self.assertNotIn("run=1",urls[0])
        with self.assertRaises(ValueError):
            build(False,cfg,profile,"http://flow.example.net")
