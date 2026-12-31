from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock

report = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-pack-report.py"))


class PackReport(TestCase):
    def test_physical(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertIsNone(report["physical"](root,"sample"))
            p = root/"sample#P#p1.ibd"
            p.write_bytes(b"abc")
            (root/"sample_other.ibd").write_bytes(b"abc")
            self.assertEqual(report["physical"](root,"sample"),p.stat().st_blocks*512)

    def test_missing(self):
        for linked, age, expected in ((1,60,True),(0,60,False),(1,600,False)):
            c = MagicMock()
            c.fetchone.side_effect = [(1,2,1,10,2,100,20),(1,linked,1-linked,0),(age,)]
            with redirect_stdout(StringIO()):
                self.assertEqual(report["audit"](c),expected)
            self.assertEqual(c.execute.call_args_list[1].args[0],"START TRANSACTION READ ONLY")
