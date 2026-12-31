import io
import os
import runpy
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from fmn_filters import cgnat_outbound as c

pilot = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-cgnat-face.py"))


class PilotFace(unittest.TestCase):
    def simulate(self, missing=False, sport=12345, resolve=None, review=False, volume=100):
        cfg = c.validate(dict(interfaces=[pilot["FACE"]], cgnat_pools=["45.238.170.0/24"]))
        end = datetime(2026, 12, 30, 23, 48)
        begin = end-timedelta(minutes=5)
        files = c.expected_names(begin, end+timedelta(minutes=2), cfg["zone"])
        def decode(path, *args, **kwargs):
            t = (begin+timedelta(seconds=files.index(path.name)*30)).isoformat()
            raw = dict(type="FLOW",first=t,last=t,src4_addr="45.238.170.3",dst4_addr="198.51.100.1",
                       proto=17,src_port=sport,dst_port=53,input_snmp=16,output_snmp=334,
                       direction=1,in_bytes=volume,in_packets=1)
            return None, [raw, dict(raw,output_snmp=368),dict(raw,input_snmp=334),
                          dict(raw,direction=0),dict(raw,src4_addr="192.0.2.9")], 5
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            for name in files[:-1] if missing else files:
                path = Path(folder)/name
                path.write_text("x")
                os.utime(path,(100,100))
            result = pilot["preview"](cfg, end, folder, decode, now=200, resolve=resolve, review=review)
            return result, output.getvalue()

    def test_two_exits_and_pool_scope(self):
        rc, text = self.simulate()
        self.assertEqual(rc, 0)
        self.assertIn("interface 30 nos pools 20 fora dos pools 10", text)
        self.assertIn("(334, 10)", text)
        self.assertIn("(368, 10)", text)
        self.assertIn("distintos dos pools 1", text)
        self.assertNotIn("45.238.", text)
        self.assertNotIn("198.51.", text)

    def test_missing_and_unusable_ports(self):
        self.assertEqual(self.simulate(missing=True)[0], 2)
        self.assertEqual(self.simulate(sport=0)[0], 2)

    def test_a10_pool_only_and_closed_files(self):
        calls = []
        def resolve(keys):
            calls.extend(keys)
            return [["100.64.3.20", 2000]]*len(keys)
        rc, text = self.simulate(resolve=resolve)
        self.assertEqual(rc, 2)  # falta TCP na amostra
        self.assertIn("UDP amostra 10 igual=10", text)
        self.assertEqual(len(calls), 10)
        self.assertEqual({k[0] for k in calls}, {"45.238.170.3"})
        self.assertNotIn("100.64.", text)
        self.assertNotIn("45.238.", text)
        calls.clear()
        self.assertEqual(self.simulate(missing=True, resolve=resolve)[0], 2)
        self.assertFalse(calls)

    def test_compare_and_redact(self):
        a, b = ["100.64.3.20", 2000], ["100.64.3.21", 3000]
        samples = {p:[("45.238.170.3",12345,p,123.25)] for p in ("tcp","udp")}
        for pair, status in [([a,a],"igual"),([None,None],"sem_mapa"),([a,None],"somente_exato"),
                             ([None,b],"somente_f4"),([a,b],"diferente"),([object(),b],"falha")]:
            def resolve(keys):
                self.assertEqual([k[3] for k in keys], [123.25,120,123.25,120])
                return pair*2
            with redirect_stdout(io.StringIO()) as output:
                rc = pilot["check_a10"](samples, resolve)
            self.assertEqual(rc, 0 if status == "igual" else 2)
            self.assertIn(status+"=1", output.getvalue())
            self.assertNotIn("100.64.", output.getvalue())
            self.assertNotIn("45.238.", output.getvalue())

    def test_historical_review(self):
        rc, text = self.simulate(review=True, volume=300000000)
        self.assertEqual(rc, 0)
        self.assertIn("nos pools 1\n", text)
        self.assertIn("volume de saida elevado", text)
        self.assertIn("Registros 20", text)
        for value in ("45.238.", "198.51.", "192.0.", "12345"):
            self.assertNotIn(value, text)
        self.assertEqual(self.simulate(review=True)[0], 2)
        rc, text = self.simulate(review=True, missing=True, volume=300000000)
        self.assertEqual(rc, 2)
        self.assertNotIn("Critérios", text)
        with self.assertRaises(ValueError):
            self.simulate(review=True, resolve=lambda keys: self.fail())

    def test_review_end(self):
        latest = datetime(2026, 12, 31, 2, 20)
        self.assertEqual(pilot["review_end"]("2026-12-31T02:13Z", latest), latest-timedelta(minutes=7))
        for stamp in ("2026-12-31T02:21Z", "2026-12-29T02:20Z", "2026-12-31T02:13"):
            with self.assertRaises(ValueError):
                pilot["review_end"](stamp, latest)
