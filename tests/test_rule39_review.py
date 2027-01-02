import contextlib
import hmac
import io
import json
import runpy
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

scripts = Path(__file__).resolve().parents[1] / "scripts"
v = runpy.run_path(str(scripts / "pilot-rule39-review.py"))


class ReviewTest(unittest.TestCase):
    def test_upgrade(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            original = (scripts / "rule39-dashboard.json").read_bytes()
            paths = [root / "rule39-dashboard.json", root / "board.json"]
            for p in paths:
                p.write_bytes(original)
            upgrade = v["deploy"]
            with patch.dict(upgrade.__globals__, ROOT=root, BOARD=paths[1]):
                upgrade("check")
                upgrade("apply")
                upgrade("apply")
                self.assertEqual(paths[0].read_bytes(), paths[1].read_bytes())
                panel = json.loads(paths[1].read_bytes())
                self.assertEqual(panel["uid"], "orbyflow-regra39")
                self.assertEqual(panel["version"], 2)
                upgrade("rollback")
                self.assertEqual(paths[1].read_bytes(), original)
                paths[1].write_bytes(b"local")
                with self.assertRaises(RuntimeError):
                    upgrade("apply")
                self.assertEqual(paths[0].read_bytes(), original)

    def test_local_read(self):
        import types

        from fmn_filters import bidir_config, filter_rules

        w = types.ModuleType("rule39_shadow")
        w.__dict__.update(runpy.run_path(str(scripts / "rule39_shadow.py")))
        key = b"x" * 32
        src = "192.0.2.3"
        ts = "2027-01-02 14:51:00"
        alias = hmac.digest(key, src.encode(), "sha256").hex()[:20]
        data = {"key": key.hex(), "alias": alias, "cases": [[ts, [256.0] * 3]]}
        rows = Counter({(src, "198.51.100.1", 999, 23, 100, 15360): 1})
        with (
            patch.dict(sys.modules, rule39_shadow=w),
            patch.object(sys, "path", sys.path.copy()),
            patch("os.geteuid", return_value=999),
            patch.object(w, "minute", return_value=rows),
            patch.object(w, "version", side_effect=[(1, 7, 11), (1, 8, 1)] * 3),
            patch.object(
                bidir_config, "read_config", return_value={"source": "huawei"}
            ),
            patch.object(
                bidir_config,
                "load_profile",
                return_value={"protected_cidrs": ["192.0.2.0/24"], "cgnat_pools": []},
            ),
            patch.object(filter_rules, "minute_files", return_value={}),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            with patch.object(sys, "stdin", io.StringIO(json.dumps(data))):
                v["local_read"]()
            self.assertEqual(json.loads(out.getvalue()), [ts, src])
            for wrong in [
                dict(data, alias="0" * 20),
                dict(data, cases=[[ts, [257] * 3]]),
            ]:
                with (
                    patch.object(sys, "stdin", io.StringIO(json.dumps(wrong))),
                    self.assertRaises(SystemExit),
                ):
                    v["local_read"]()
