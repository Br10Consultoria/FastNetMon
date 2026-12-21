import sys,unittest,tempfile,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"grafana"))
import organize_dashboards as o
class Tests(unittest.TestCase):
    def test_consolidation(self):
        for ch in (True,False):
            d=o.consolidate(ch)
            self.assertEqual(d["uid"],"orbyflow-huawei-consolidado")
            panels=d["panels"]+[p for row in d["panels"] for p in row["panels"]]
            self.assertEqual(len({p["id"] for p in panels}),len(panels))
            self.assertGreater(len(panels),20)
            self.assertTrue(all(p["collapsed"] for p in d["panels"]))
    def test_security_catalog_removes_repeated_entry_points_but_keeps_details(self):
        import tempfile
        import json
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            o.organize(o.ROOT/"grafana"/"dashboards",out,False,"a10")
            central=json.loads((out/"orbyflow-central.json").read_text())
            content=" ".join(p["options"]["content"] for p in central["panels"])
            self.assertIn("/d/orbyflow-f4-ataques",content)
            self.assertNotIn("/d/orbyflow-analise-ataques",content)
            self.assertNotIn("/d/orbyflow-ataques-originados",content)
            main=json.loads((out/"orbyflow-f4-ataques.json").read_text())
            urls={link["url"] for link in main["links"]}
            self.assertIn("/d/orbyflow-analise-ataques",urls)
            self.assertIn("/d/orbyflow-ataques-originados",urls)
            self.assertTrue((out/"orbyflow-cgnat.json").exists())

    def test_vendor(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            o.organize(o.ROOT/"grafana"/"dashboards",p,False,"mikrotik")
            d=json.loads((p/"orbyflow-central.json").read_text())
            content=" ".join(x["options"]["content"] for x in d["panels"])
            self.assertNotIn("/d/orbyflow-cgnat-portas",content)
            self.assertIn("MikroTik",content)
            self.assertTrue((p/"orbyflow-cgnat-portas.json").exists())
    def test_unknown_cgnat_never_shows_a10_dashboard_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            o.organize(o.ROOT/"grafana"/"dashboards",p,False,"unknown",
                       "https://flow.example.net:8443")
            home=json.loads((p/"orbyflow-central.json").read_text())
            content=" ".join(x["options"]["content"] for x in home["panels"])
            self.assertNotIn("/d/orbyflow-cgnat-portas",content)
            self.assertNotIn("/d/orbyflow-cgnat-assinantes",content)
            self.assertIn("painéis exclusivos A10 ocultos",content)
            self.assertIn("https://flow.example.net:8443/analise/rapida",content)

    def test_official_dashboards_are_locked_and_inactive_mikrotik_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            o.organize(o.ROOT/"grafana"/"dashboards",p,False,"a10",
                       "https://flow.example.net:8443",mikrotik_active=False)
            home=json.loads((p/"orbyflow-central.json").read_text())
            content=" ".join(x["options"]["content"] for x in home["panels"])
            self.assertFalse(home["editable"])
            self.assertNotIn("MikroTik — IPs, Redes e Interfaces",content)
            self.assertIn("Consultas rápidas",content)
            managed=json.loads((p/"orbyflow-huawei-consolidado.json").read_text())
            self.assertFalse(managed["editable"])
        provider=(o.ROOT/"grafana"/"provisioning"/"dashboards"/"orbymon.yml").read_text()
        self.assertIn("allowUiUpdates: false",provider)

    def test_quick_link_requires_explicit_https_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            o.organize(o.ROOT/"grafana"/"dashboards",p,False,"a10",
                       "https://flow.example.net:8443")
            home=json.loads((p/"orbyflow-central.json").read_text())
            content=" ".join(x["options"]["content"] for x in home["panels"])
            self.assertIn("https://flow.example.net:8443/analise/rapida",content)
            self.assertIn("https://flow.example.net:8443/analise",content)
            self.assertIn("Consultas rápidas",content)
        for bad in ("http://flow.example.net", "https://u:pwd@host",
                    "https://flow.example.net/x?token=a", "https://flow.example.net/../admin"):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                o.validated_admin_url(bad)

