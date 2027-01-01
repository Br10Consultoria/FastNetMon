from datetime import timedelta
from decimal import Decimal
import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest

a = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-f2-archive.py"))


class ArchiveTests(unittest.TestCase):
    def test_recheck(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            payload = b"abc"
            digest = hashlib.sha256(payload).hexdigest()
            packed = a["gzip"].compress(payload)
            for _ in range(2):
                self.assertEqual(a["publish"](path, "x", packed, digest), len(packed))
            with self.assertRaises(RuntimeError):
                a["publish"](path, "x", packed, "wrong")
            self.assertEqual((path/"x").read_bytes(), packed)

    def test_minute_gap(self):
        class Cursor(list):
            description = [(k,) for k in a["ORDER"].split(",") + ["x"]*8 +
                           ["src_latitude", "src_longitude", "dst_latitude", "dst_longitude"] + ["y"]*3]

            def execute(self, *args):
                pass

        rows = Cursor(("huawei", a["DAY"]+timedelta(minutes=i)) + ("á\n",)*15 +
                      (None, Decimal("1.123456"), None, None, 1.5, 1e12, 2**63)
                      for i in range(10))
        self.assertEqual(a["segment"](rows, a["DAY"], "ddl")[1], 10)
        rows.pop()
        with self.assertRaisesRegex(RuntimeError, "Cobertura"):
            a["segment"](rows, a["DAY"], "ddl")
