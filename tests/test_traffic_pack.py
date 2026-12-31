from datetime import datetime
from pathlib import Path
import runpy
from unittest import TestCase
from unittest.mock import MagicMock, patch
from tempfile import TemporaryDirectory

p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-traffic-pack.py"))
codec = p["codec"]
row = (datetime(2026,12,31),64512,"","BR",0,"","tcp",443,1234,5678,90)


class TrafficPack(TestCase):
    def test_restore(self):
        blob, digest, size = codec["pack_traffic"]([row]*100, 9000)
        self.assertLess(len(blob),size)
        self.assertEqual(codec["unpack_traffic"](blob,digest,9000),[row]*100)
        for args in ((blob[:-1],digest,9000),(blob,digest,9001)):
            with self.assertRaises(ValueError):
                codec["unpack_traffic"](*args)

    def test_unknown_importer(self):
        with self.assertRaises(RuntimeError):
            p["build"](b"other",0)

    def test_partial_commit_rejected(self):
        cur = MagicMock()
        blob, digest, size = codec["pack_traffic"]([row],90)
        cur.fetchone.side_effect = [(1,blob,digest,90,1),(0,)]
        with self.assertRaisesRegex(RuntimeError,"Checkpoint"):
            p["inspect"](cur, True)
        cur.executemany.assert_not_called()

    def test_revert_owned_files_only(self):
        with TemporaryDirectory() as folder:
            drop = Path(folder)/"pilot.conf"
            module = Path(folder)/"pilot.py"
            with patch.dict(p["uninstall"].__globals__, DROP=drop, MODULE=module, ctl=lambda *a:""):
                drop.write_bytes(b"other")
                with self.assertRaises(RuntimeError):
                    p["uninstall"]()
                self.assertEqual(drop.read_bytes(),b"other")
                drop.unlink()
                p["publish"](drop,p["CONFIG"])
                p["publish"](module,p["CODE"].read_bytes())
                p["uninstall"]()
                self.assertFalse(drop.exists())
                self.assertFalse(module.exists())

    def test_writer_fallback(self):
        write = codec["compact_traffic"]
        def collect(records, batch):
            batch.rows.extend(records)
        with patch.dict(write.__globals__, process_file=collect, __package__="fmn_filters"):
            cur = MagicMock()
            write(cur, [row], MagicMock(), MagicMock(), 90)
            self.assertIn("INSERT INTO orby_traffic_pack_v1",cur.execute.call_args.args[0])
            cur.executemany.assert_not_called()
            named = row[:2]+("ASN",)+row[3:]
            write(cur, [named], MagicMock(), MagicMock(), 90)
            self.assertIn("INSERT INTO orby_traffic_minute",cur.executemany.call_args.args[0])
