import hmac
import json
import runpy
import unittest
from pathlib import Path

scripts = Path(__file__).resolve().parents[1] / "scripts"
live = runpy.run_path(str(scripts / "pilot-rule39-live.py"))
HEADER = "srcAddr,dstAddr,dstPort,inPackets,inBytes\n"
IP = "192.0.2.1"
KEY = b"x" * 32
ALIAS = hmac.digest(KEY, IP.encode(), "sha256").hex()[:20]


class LiveTest(unittest.TestCase):
    def test_ports(self):
        first = live["decode"](HEADER + f"{IP},198.51.100.2,23,15360,921600\n")
        last = live["decode"](
            HEADER
            + f"{IP},198.51.100.1,23,7500,450000\n" * 2
            + f"{IP},198.51.100.2,2323,3000,180000\n192.0.2.3,198.51.100.1,23,40000,9000000\n"
        )
        window = [first, first, last]
        expected = [256, 256, 300, 4, 1]
        self.assertEqual(
            live["summarize"](window, KEY, ALIAS, expected),
            [[IP, 23, 15000, 900000, 1, 2], [IP, 2323, 3000, 180000, 1, 1]],
        )
        for wrong in ([256, 256, 301, 4, 1], [256, 256, 300, 5, 1]):
            self.assertEqual(live["summarize"](window, KEY, ALIAS, wrong), [])
        self.assertEqual(live["summarize"](window, KEY, "0" * 20, expected), [])

    def test_invalid_bytes(self):
        for text in ("", HEADER, HEADER + f"{IP},198.51.100.1,23,20,-1\n"):
            with self.assertRaises(ValueError):
                live["decode"](text)
        self.assertFalse(live["decode"](HEADER + "No matching flows\n"))

    def test_view(self):
        v = runpy.run_path(str(scripts / "pilot-rule39-review.py"))
        old = v["dashboard"]((scripts / "rule39-dashboard.json").read_bytes())
        board = json.loads(live["dashboard"](v, old))
        panels = board["panels"]
        self.assertEqual(board["uid"], "orbyflow-regra39")
        self.assertEqual(len({p["id"] for p in panels}), 10)
        for p in [panels[1], *panels[-2:]]:
            self.assertIn("IP de origem", p["targets"][0]["rawSql"])
        sql = panels[1]["targets"][0]["rawSql"]
        for name in ("Hora Bahia", "Porta destino", "PPS", "Mbps", "UTC"):
            self.assertIn(name, sql)
        self.assertIn("l.octets*8.0/60000000", sql)
