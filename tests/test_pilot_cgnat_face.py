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
    def simulate(self, missing=False, sport=12345):
        cfg = c.validate(dict(interfaces=[pilot["FACE"]], cgnat_pools=["45.238.170.0/24"]))
        end = datetime(2026, 12, 30, 23, 48)
        begin = end-timedelta(minutes=5)
        files = c.expected_names(begin, end+timedelta(minutes=2), cfg["zone"])
        def decode(path, *args, **kwargs):
            t = (begin+timedelta(seconds=files.index(path.name)*30)).isoformat()
            raw = dict(type="FLOW",first=t,last=t,src4_addr="45.238.170.3",dst4_addr="198.51.100.1",
                       proto=17,src_port=sport,dst_port=53,input_snmp=16,output_snmp=334,
                       direction=1,in_bytes=100,in_packets=1)
            return None, [raw, dict(raw,output_snmp=368),dict(raw,input_snmp=334),
                          dict(raw,direction=0),dict(raw,src4_addr="192.0.2.9")], 5
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as output:
            for name in files[:-1] if missing else files:
                path = Path(folder)/name
                path.write_text("x")
                os.utime(path,(100,100))
            result = pilot["preview"](cfg, end, folder, decode, now=200)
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
