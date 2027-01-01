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
                if len(args) == 2:
                    self.minute = args[1][0]

            def __iter__(self):
                return (r for r in list.__iter__(self) if r[1] == self.minute)

        rows = Cursor(("huawei", a["DAY"]+timedelta(minutes=i)) + ("á\n",)*15 +
                      (None, Decimal("1.123456"), None, None, 1.5, 1e12, 2**63)
                      for i in range(10))
        self.assertEqual(a["segment"](rows, a["DAY"], "ddl")[1], 10)
        rows.pop()
        with self.assertRaisesRegex(RuntimeError, "Cobertura"):
            a["segment"](rows, a["DAY"], "ddl")

    def test_f4_one_minute(self):
        class Cursor:
            description = [(k,) for k in a["F4_COLUMNS"]]
            calls = []

            def execute(self, sql, args=None):
                if args:
                    self.calls.append((sql, args))

            def __iter__(self):
                yield ("huawei", self.calls[-1][1][0], "out", "pool", "P", "192.0.2.1",
                       "100.64.0.1", "2001:db8::1", "tcp", 0, 443, 16, 334, 2.5, 9.75, 0, 0, 1)

        c = Cursor()
        data, count = a["segment"](c, a["DAY"], "ddl", True)
        self.assertEqual(count, 10)
        self.assertEqual(len(c.calls), 10)
        for i, (sql, bounds) in enumerate(c.calls):
            self.assertNotIn("PARTITION", sql)
            self.assertIn("orby_flow_minute FORCE INDEX (PRIMARY)", sql)
            self.assertEqual(bounds, (a["DAY"] + timedelta(minutes=i),
                                      a["DAY"] + timedelta(minutes=i+1)))
        self.assertEqual(a["decode"](data.splitlines()[-1], True), next(iter(c)))

    def test_refuse_scan(self):
        class Cursor:
            description = [("type",), ("key",), ("rows",)]

            def execute(self, *args):
                pass

            def fetchone(self):
                return ("ALL", None, 9999999)

        with self.assertRaisesRegex(RuntimeError, "Plano"):
            a["plan"](Cursor(), False, a["DAY"])

    def test_timeout_does_not_duplicate_partial_minute(self):
        from unittest.mock import patch

        class Cursor:
            description = [(k,) for k in a["F4_COLUMNS"]]
            failed = False

            def execute(self, sql, args=None):
                if args is None:
                    return
                self.minute = args[0]
                self.start = args[-1]+1 if len(args) > 2 else 0
                if self.start == 1024 and not self.failed:
                    self.failed = True
                    raise Exception(1969)
                self.size = int(sql.split("LIMIT ")[1])

            def __iter__(self):
                total = 1025 if self.minute.minute == 29 else 1
                for i in range(self.start, min(total, self.start+self.size)):
                    yield ("huawei", self.minute, "out", "pool", "P", "192.0.2.1",
                           "", "2001:db8::1", "tcp", 0, 443, 16, i, 2.5, 9.75, 0, 0, 1)

        c = Cursor()
        with patch("time.sleep"):
            data, count = a["segment"](c, a["DAY"]+timedelta(minutes=20), "ddl", True)
        self.assertTrue(c.failed)
        self.assertEqual(count, 1034)
        self.assertEqual([a["decode"](r, True)[12] for r in data.splitlines()[10:]], list(range(1025)))
