import sys,unittest,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"grafana"))
import build_netmap_dashboard as b

class Tests(unittest.TestCase):
    def test_public_does_not_query_private_views(self):
        d=b.build()
        self.assertEqual(d["uid"],"orbyflow-cgnat-netmap")
        self.assertTrue(any("Cobertura NETMAP por janela" in p["title"] for p in d["panels"]))
        for p in d["panels"]:
            for t in p.get("targets",[]):
                self.assertNotIn("orbymon_private",t["rawSql"])
                self.assertNotIn("private_ip",t["rawSql"])
                self.assertEqual(t["datasource"],b.DS)

    def test_private_filters_and_layout(self):
        d=b.build(True)
        self.assertEqual({x["name"] for x in d["templating"]["list"]},{"iface","ip","proto","classe"})
        ids=set()
        end=0
        for p in d["panels"]:
            self.assertNotIn(p["id"],ids);ids.add(p["id"])
            self.assertEqual(p["gridPos"]["y"],end);end+=p["gridPos"]["h"]
            for t in p.get("targets",[]):
                s=t["rawSql"]
                self.assertIn("$__unixEpochFrom()",s)
                self.assertIn("${iface:sqlstring}",s)
                self.assertNotIn("orby_netmap_versions",s)
                self.assertNotIn("orby_cgnat_private_windows",s)
                self.assertNotIn("src_port",s)
                if b.RANK in s or b.DEST in s:
                    for name in ("ip","proto","classe"):
                        self.assertIn("${"+name+":sqlstring}",s)
        self.assertTrue(any(b.GROUP in t["rawSql"] for p in d["panels"] for t in p.get("targets",[])))

    def test_deployment_has_limited_permissions(self):
        script=ROOT/"scripts/deploy-netmap-grafana.sh"
        subprocess.run(["bash","-n",str(script)],check=True)
        s=script.read_text()
        self.assertNotIn("GRANT SELECT ON orbymon_private.*",s)
        self.assertIn("--private-ips",s)
        self.assertIn("--public-only",s)
        self.assertIn("REVOKE SELECT",s)
        self.assertIn("orby_netmap_versions orby_cgnat_private_windows",s)
        sql=(ROOT/"sql/cgnat_netmap_grafana.sql").read_text()
        self.assertNotIn("orby_netmap_versions",sql)
        self.assertNotIn("src_port",sql)
