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

    def test_worker_full_window(self):
        # Exercita o worker com o módulo v1 real, arquivos de 30s e dois leitores de teste.
        import contextlib
        import importlib.util
        import io
        import os
        import sys
        import tempfile
        from datetime import datetime, timezone
        from unittest.mock import patch

        from fmn_filters import bidir_config

        spec = importlib.util.spec_from_file_location(
            "rule39_shadow", scripts / "rule39_shadow.py"
        )
        w = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(w)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            w.FOLDER = folder
            binaries = []
            for version in ["1.7.11", "1.8.1"]:
                binary = folder / version
                binary.write_text(f"""#!/bin/sh
if [ "$1" = "-V" ]; then echo 'Version: {version}'; exit 0; fi
test "$4" = 'csv:%sa,%da,%dp,%ipkt,%ibyt' || exit 2
cat "$2"
""")
                binary.chmod(0o700)
                binaries.append(str(binary))
            w.READERS = tuple(binaries)
            start = datetime(2027, 1, 2, 15, 44, tzinfo=timezone.utc).timestamp()
            for i in range(6):
                path = folder / f"nfcapd.2027010215{i:04}"
                path.write_text(HEADER + f"{IP},198.51.100.1,23,7680,460800\n")
                ts = start + 30 * (i + 1)
                os.utime(path, (ts, ts))
            request = {
                "key": KEY.hex(),
                "jobs": [["2027-01-02 15:46:00", ALIAS, 256, 256, 256, 6, 0]],
            }
            with (
                patch.dict(sys.modules, rule39_shadow=w),
                patch.object(sys, "path", sys.path.copy()),
                patch("os.geteuid", return_value=999),
                patch.object(w, "reader_identity", return_value=1),
                patch.object(
                    bidir_config,
                    "read_config",
                    return_value={"source": "huawei", "cgnat_profile_path": "demo"},
                ),
                patch.object(
                    bidir_config,
                    "load_profile",
                    return_value={
                        "protected_cidrs": ["192.0.2.0/24"],
                        "cgnat_pools": [],
                    },
                ),
                patch.object(sys, "stdin", io.StringIO(json.dumps(request))),
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                live["worker"]()
            self.assertEqual(
                json.loads(out.getvalue()), [[[IP, 23, 15360, 921600, 1, 2]]]
            )

    def test_upgrade_only_recognized_reader(self):
        import hashlib
        import tempfile
        from unittest.mock import patch

        replace = live["replaceable"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reader = root / live["NAME"]
            previous = b"known"
            with patch.dict(
                replace.__globals__,
                ROOT=root,
                BROKEN_D54A485=hashlib.sha256(previous).hexdigest(),
            ):
                self.assertTrue(replace(reader, b"new"))
                reader.write_bytes(previous)
                self.assertTrue(replace(reader, b"new"))
                unit = root / "unit.service"
                unit.write_bytes(previous)
                with self.assertRaises(RuntimeError):
                    replace(unit, b"new")
                reader.write_bytes(b"custom")
                with self.assertRaises(RuntimeError):
                    replace(reader, b"new")
                reader.write_bytes(b"new")
                self.assertFalse(replace(reader, b"new"))
