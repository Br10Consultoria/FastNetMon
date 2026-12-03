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
    def test_vendor(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            o.organize(o.ROOT/"grafana"/"dashboards",p,False,"mikrotik")
            d=json.loads((p/"orbyflow-central.json").read_text())
            content=" ".join(x["options"]["content"] for x in d["panels"])
            self.assertNotIn("/d/orbyflow-cgnat-portas",content)
            self.assertIn("MikroTik",content)
            self.assertTrue((p/"orbyflow-cgnat-portas.json").exists())
