import json
import runpy
import unittest
from collections import Counter
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch

scripts = Path(__file__).resolve().parents[1] / "scripts"
shadow = runpy.run_path(str(scripts / "rule39_shadow.py"))
pilot = runpy.run_path(str(scripts / "pilot-rule39.py"))
end = datetime(2027, 1, 2, 13, 4)
src = "192.0.2.1"
dst = "198.51.100.1"


def flows(ip=src, p=15360):
    return Counter({(ip, dst, 1200, 23, 100, p): 1})


def analyze(window, prior=None, reverse=None, scope="explicit_dedicated"):
    data = {end - i * shadow["MIN"]: w for i, w in enumerate(reversed(window))}
    data[end - 3 * shadow["MIN"]] = prior

    def fetch(t, rev):
        value = reverse if rev else data[t]
        if value is None:
            raise shadow["Gap"]("cobertura")
        return value

    scopes = Mock()
    scopes.classification_origin.return_value = scope
    scopes.is_local.return_value = False
    return shadow["analyze"](end, fetch, scopes, None, b"x" * 32)


class TestRule39(unittest.TestCase):
    def test_example(self):
        result = analyze(
            [flows(), flows(), flows(p=19456)],
            Counter(),
            Counter({(dst, src, 23, 1200, 110, 1): 1}),
        )
        self.assertEqual(
            (result["legacy"], result["persistent"], result["opened"]), (1, 1, 1)
        )
        item = result["sources"][0]
        self.assertEqual(item["pps"], [256, 256, 324.27])
        self.assertEqual(
            (item["destinations"], item["returns"], item["port23"]), (1, 1, 3)
        )
        for ip in [src, dst]:
            self.assertNotIn(ip, json.dumps(result))

    def test_threshold(self):
        self.assertFalse(shadow["above"](flows(p=12000)))
        self.assertTrue(shadow["above"](flows(p=12001)))

    def test_alternating(self):
        leaders = [flows("192.0.2." + str(i), 20000) for i in range(2, 5)]
        result = analyze(leaders, Counter())
        self.assertEqual((result["legacy"], result["persistent"]), (1, 0))
        result = analyze([x + flows() for x in leaders], Counter())
        self.assertEqual(result["persistent"], 1)
        self.assertIsNone(result["sources"][0]["returns"])

    def test_overlapping(self):
        result = analyze([flows()] * 3, flows())
        self.assertEqual(
            (result["legacy"], result["opened"], result["persistent"]), (0, 0, 1)
        )
        later = analyze([flows()] * 3, flows("192.0.2.2"))
        self.assertEqual((later["legacy"], later["opened"]), (0, 1))
        self.assertEqual(result["sources"][0]["alias"], later["sources"][0]["alias"])

    def test_missing(self):
        with self.assertRaises(shadow["Gap"]):
            analyze([flows(), None, flows()])
        result = analyze([flows()] * 3)
        self.assertIsNone(result["legacy"])
        self.assertIsNone(result["opened"])

    def test_nat(self):
        lookup = shadow["correlate"]
        self.assertEqual(lookup(flows(), lambda k: [None, None])[0], "sem_mapa")
        self.assertEqual(
            lookup(flows(), lambda k: [("100.64.0.1", 12)] * 2), ("concordante", 1, 1)
        )
        self.assertEqual(
            lookup(flows(), lambda k: [("100.64.0.1", 12), ("100.64.0.2", 12)])[0],
            "divergente",
        )
        rows = Counter(
            {(src, f"198.51.100.{i}", 1200, 2323, 100, 1000): 1 for i in range(1, 21)}
        )
        self.assertEqual(analyze([rows] * 3)["sources"][0]["level"], "prioritario")
        item = analyze([rows] * 3, scope="cgnat_pool")["sources"][0]
        self.assertEqual((item["nat"], item["level"]), ("indisponivel", "persistente"))

    def test_reader(self):
        header = ",".join(shadow["HEADER"]) + "\n"
        self.assertEqual(shadow["decode"](header + "No matching flows\n"), Counter())
        with self.assertRaises(shadow["Gap"]):
            shadow["decode"](header)
        with (
            patch.dict(
                shadow["minute"].__globals__,
                identity=lambda _: 1,
                read=Mock(side_effect=[flows(), Counter()]),
            ),
            self.assertRaisesRegex(shadow["Gap"], "leitores"),
        ):
            shadow["minute"](["a", "b"], "test")

    def test_journal(self):
        self.assertEqual(len(pilot["CASES"]), 14)
        self.assertIn(end, pilot["CASES"])
        log = "SOC UTC=2027-01-02T13:04 ciclo=5325 equivalentes=18/18 com_fluxo=13 sem_limite=[] historico=36=63/147 sequencias=[39]"
        with patch(
            "subprocess.check_output",
            return_value=log
            + "\n"
            + log.replace("18/18", "17/18").replace("[39]", "[]"),
        ):
            self.assertEqual(pilot["observed"](), {end: 1})

    def test_missing_archive_allows_running_monitor_but_not_reader_failure(self):
        collect = pilot["collect"]

        def run(status):
            def worker(times):
                return [{"stamp": str(t), "status": status} for t in times]

            c = Mock()
            c.fetchall.return_value = []
            with patch.dict(
                collect.__globals__, worker=worker, check=Mock(), store=Mock()
            ):
                collect(Mock(), c, True)

        run("cobertura")
        with self.assertRaises(RuntimeError):
            run("leitores")
