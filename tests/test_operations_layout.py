import importlib.util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grafana"))
from build_port_investigation import build
from operations_layout import layout, PORTS, HOME

spec = importlib.util.spec_from_file_location("grafana_pilot", ROOT/"scripts/pilot-grafana.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
ADMIN = "https://flow.example.org:8443"


def ports(ch):
    cfg = {"source": "huawei", "observation_ifindexes": {"in": [175], "out": [175]},
           "transit_customers": []}
    return build(ch, cfg, {"protected_cidrs": ["192.0.2.0/24"]}, ADMIN)


class Operations(unittest.TestCase):
    def test_catalog(self):
        from organize_dashboards import organize
        out = self.folder/"catalog"
        organize(ROOT/"grafana/dashboards", out, True, "a10", ADMIN)
        home = json.loads((out/"orbyflow-central.json").read_text())
        self.assertEqual([p["id"] for p in home["panels"]], list(range(1, 9)))
        self.assertIn(ADMIN+"/saude", home["panels"][-1]["options"]["content"])

    def test_layout(self):
        for ch in (True, False):
            old = ports(ch)
            new = layout(old, {PORTS})
            self.assertEqual(new, layout(new, {PORTS}))
            self.assertEqual(old["templating"], new["templating"])
            self.assertEqual(old.get("links"), new.get("links"))
            cells = set()
            for panel in new["panels"]:
                g = panel["gridPos"]
                for x in range(g["x"], g["x"]+g["w"]):
                    for y in range(g["y"], g["y"]+g["h"]):
                        self.assertLess(x, 24)
                        self.assertNotIn((x, y), cells)
                        cells.add((x, y))
                if panel["type"] == "text":
                    continue
                original = old["panels"][panel["id"]-1]
                for key in ("targets", "datasource", "title"):
                    self.assertEqual(panel[key], original[key])
                for rule in original["fieldConfig"]["overrides"]:
                    self.assertIn(rule, panel["fieldConfig"]["overrides"])

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for obj, key, value in ((pilot, "STATE", self.folder/"backup"),
                                (pilot.ui, "BOARDS", self.folder),
                                (pilot, "health", lambda: "same"),
                                (pilot.ui, "command", lambda *args: b"")):
            mock = patch.object(obj, key, value)
            mock.start()
            self.addCleanup(mock.stop)
        home = dict(uid=HOME, panels=[dict(type="text", title="Segurança e investigação",
                    options=dict(content="- [C2](/d/orbyflow-c2-botnets)"))])
        for board in (home, ports(True)):
            (self.folder/(board["uid"]+".json")).write_text(json.dumps(board))

    def test_reversible(self):
        changes = pilot.plan(ADMIN)
        pilot.apply(changes, "same")
        pilot.verify()
        central = self.folder/(HOME+".json")
        self.assertIn(ADMIN+"/evidencias-ip", central.read_text())
        self.assertIn("/d/orbyflow-c2-botnets", central.read_text())
        central.write_text("local")
        with self.assertRaises(pilot.ui.Stop):
            pilot.restore()
        for name, (old, new, _) in changes.items():
            if name != central.name:
                self.assertEqual((self.folder/name).read_bytes(), new)
        central.write_bytes(changes[central.name][1])
        pilot.restore()
        for name, (old, new, _) in changes.items():
            self.assertEqual((self.folder/name).read_bytes(), old)

    def test_auto_restore(self):
        changes = pilot.plan(ADMIN)
        with patch.object(pilot, "health", side_effect=["same", "different"]):
            with self.assertRaises(pilot.ui.Stop):
                pilot.apply(changes, "same")
        for name, (old, new, _) in changes.items():
            self.assertEqual((self.folder/name).read_bytes(), old)

    def test_noc_soc_preserves_queries_and_rollback(self):
        noc = pilot.noc
        for name in noc.FILES:
            data = (ROOT/"grafana/dashboards"/name).read_bytes()
            (self.folder/name).write_bytes(data)
        changes = pilot.plan_noc(ADMIN)
        self.assertEqual(set(changes), set(noc.FILES))
        for name, (old, new, _) in changes.items():
            before = json.loads(old)
            after = json.loads(new)
            self.assertEqual(after, noc.modernize(after, set(), ADMIN))
            self.assertEqual(before.get("templating"), after.get("templating"))
            self.assertEqual(before["uid"], after["uid"])
            self.assertIn(ADMIN+"/evidencias-ip", [x["url"] for x in after["links"]])
            panels = {p["id"]: p for p in after["panels"]}
            self.assertEqual(len(panels), len(before["panels"])+1)
            for original in before["panels"]:
                updated = panels[original["id"]]
                for key in ("datasource", "targets", "links", "transformations"):
                    self.assertEqual(original.get(key), updated.get(key))
            cells = set()
            for panel in panels.values():
                g = panel["gridPos"]
                self.assertLessEqual(g["x"]+g["w"], 24)
                area = {(x,y) for x in range(g["x"], g["x"]+g["w"])
                        for y in range(g["y"], g["y"]+g["h"])}
                self.assertFalse(area & cells)
                cells.update(area)
            if before["uid"] == noc.F4:
                self.assertNotIn("1:2048", panels[1]["options"]["content"])
            if before["uid"] == noc.NOC:
                self.assertEqual(panels[6]["type"], "timeseries")
                self.assertEqual(panels[5]["gridPos"]["y"], panels[22]["gridPos"]["y"])
        with patch.object(pilot, "FILES", tuple(noc.FILES)):
            pilot.apply(changes, "same")
            pilot.verify()
            pilot.restore()
            for name, (old, _, _) in changes.items():
                self.assertEqual((self.folder/name).read_bytes(), old)

    def test_noc_custom_panel_is_preserved(self):
        noc = pilot.noc
        board = json.loads((ROOT/"grafana/dashboards-clickhouse/orbyflow-overview.json").read_text())
        self.assertEqual(noc.modernize(board, set())["uid"], noc.NOC)
        board["panels"].append({"id": 999})
        with self.assertRaises(ValueError):
            noc.modernize(board, set())

    def test_capacity_pilot(self):
        from build_transit_networks import build as transit
        from operations_layout import TAG
        cap = pilot.capacity
        cfg = {"source":"huawei", "observation_ifindexes":{"in":[1],"out":[2]},
               "transit_customers":[{"name":"Cliente","asn":268341,"cidrs":["45.238.170.0/23"]}]}
        for name, uid in cap.FILES.items():
            if uid == HOME:
                board = dict(uid=HOME, tags=[TAG], panels=[dict(id=1, type="text",
                             gridPos=dict(x=0,y=0,w=24,h=4), options={"content":"local"})])
            elif uid in (cap.BGP, cap.ASN):
                board = transit(True, cfg, {"protected_cidrs":[]}, uid==cap.ASN)
            else:
                board = json.loads((ROOT/"grafana/dashboards"/name).read_text())
            (self.folder/name).write_text(json.dumps(board))
        (self.folder/(PORTS+".json")).write_text(json.dumps(layout(ports(True), {PORTS})))
        changes = pilot.plan_capacity(ADMIN)
        self.assertEqual(set(changes), set(cap.FILES))
        for name, (old, new, _) in changes.items():
            before, after = json.loads(old), json.loads(new)
            self.assertEqual(after, cap.update(after, set(cap.FILES.values()), ADMIN))
            self.assertEqual(before.get("templating"), after.get("templating"))
            panels = {p["id"]:p for p in after["panels"]}
            self.assertEqual(len(panels), len(after["panels"]))
            cells = set()
            for p in panels.values():
                g = p["gridPos"]
                area = {(x,y) for x in range(g["x"], g["x"]+g["w"])
                        for y in range(g["y"], g["y"]+g["h"])}
                self.assertFalse(area & cells)
                cells.update(area)
            for p in before["panels"]:
                for key in ("targets", "datasource", "links"):
                    self.assertEqual(p.get(key), panels[p["id"]].get(key))
            if 101 in panels:
                query = panels[101]["targets"][0]["rawSql"]
                self.assertTrue(query.startswith("SELECT "))
                self.assertNotIn("orby_health", query)
                self.assertNotIn("orbymon_private", query)
                self.assertNotIn(";", query)
        with patch.object(pilot, "FILES", tuple(changes)):
            pilot.apply(changes, "same")
            self.assertEqual(pilot.capacity_files(), tuple(changes))
            pilot.restore()
            for name,(old,_,_) in changes.items():
                self.assertEqual((self.folder/name).read_bytes(), old)
        (self.folder/(cap.PORTS+".json")).unlink()
        partial = pilot.plan_capacity(ADMIN)
        self.assertNotIn(cap.PORTS+".json", partial)
        self.assertNotIn("/d/"+cap.PORTS, partial[cap.USERS+".json"][1].decode())
