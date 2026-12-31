import gzip
import importlib.util
from pathlib import Path
import tempfile
from unittest import TestCase, mock

ROOT = Path(__file__).resolve().parents[1]


class PilotCompression(TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("a10pilot", ROOT/"scripts/pilot-a10-compression.py")
        p = self.p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(p)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        p.STAGE, p.DROP, p.FOLDER, p.TEMP = root/"stage", root/"unit/test.conf", root, folder.name
        p.LIVE = ROOT/"scripts/orbymon-retention.sh"
        self.file = root/"hour.gz"
        self.original = gzip.compress(b"synthetic-1234\n"*150000, 1)
        self.file.write_bytes(self.original)
        p.ctl = mock.Mock()
        p.prop = lambda unit, key: {
            "ActiveState": "inactive" if unit == p.UNIT else "active",
            "InvocationID": "id", "FragmentPath": str(ROOT/"deploy/systemd"/p.UNIT),
            "ExecStart": f"{{ path=/usr/bin/bash ; argv[]=/usr/bin/bash {p.LIVE} ; }}",
            "NeedDaemonReload": "no", "NextElapseUSecRealtime": "next",
            "BindReadOnlyPaths": f"{p.STAGE}:{p.LIVE}" if p.DROP.exists() else "",
            "DropInPaths": str(p.DROP) if p.DROP.exists() else ""}[key]

    def test_full_hour_roundtrip(self):
        self.assertTrue(self.p.benchmark(self.file))
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(list(self.p.FOLDER.iterdir()), [self.file])

    def test_corrupt_archive(self):
        self.file.write_bytes(self.original[:-5])
        with self.assertRaises(EOFError):
            self.p.benchmark(self.file)
        self.assertFalse(self.p.DROP.exists())

    def test_no_gain(self):
        p = self.p
        p.choose = lambda now: self.file
        p.benchmark = lambda path: False
        with self.assertRaisesRegex(RuntimeError, "Sem ganho"):
            p.execute("apply")
        p.ctl.assert_not_called()
        self.assertFalse(p.STAGE.exists())

    def test_apply_and_rollback(self):
        p = self.p
        p.choose = lambda now: self.file
        p.benchmark = lambda path: True
        with mock.patch.object(p.subprocess, "run"):
            p.execute("apply")
        p.execute("verify")
        self.assertEqual(p.STAGE.read_bytes().replace(b"gzip -6", b"gzip -1"), p.LIVE.read_bytes())
        p.execute("rollback")
        self.assertFalse(p.DROP.exists())
        self.assertFalse(p.STAGE.exists())
        self.assertEqual(p.ctl.call_args_list, [mock.call("daemon-reload")]*2)

    def test_verification_failure(self):
        p = self.p
        p.choose = lambda now: self.file
        p.benchmark = lambda path: True
        p.verify = mock.Mock(side_effect=RuntimeError)
        with mock.patch.object(p.subprocess, "run"), self.assertRaises(RuntimeError):
            p.execute("apply")
        self.assertFalse(p.DROP.exists())
        self.assertFalse(p.STAGE.exists())

    def test_unknown_base(self):
        self.p.LIVE = self.file
        with self.assertRaisesRegex(RuntimeError, "divergente"):
            self.p.check()

    def test_resume(self):
        p = self.p
        hour = p.datetime(2020, 1, 2, 3, tzinfo=p.timezone.utc)
        self.file.rename(p.FOLDER/"nat-events-2020010203.tsv.gz")
        with mock.patch.object(p, "measure", wraps=p.measure) as measure, \
                mock.patch.object(p, "preflight"):
            p.execute("resume", hour)
        measure.assert_called_once()
        self.assertEqual(measure.call_args.args[1], ["/usr/bin/gzip", "-6c"])
        self.assertIn(f"ExecStart=/usr/bin/bash {p.LIVE}", p.DROP.read_text())
        self.assertEqual(p.STAGE.stat().st_mode & 0o777, 0o600)
        p.execute("rollback")

    def test_preflight_failure_no_install(self):
        p = self.p
        p.choose = lambda now: self.file
        p.benchmark = lambda path: True
        with mock.patch.object(p, "preflight", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            p.execute("apply")
        self.assertFalse(p.STAGE.exists())
        self.assertFalse(p.DROP.exists())
        p.ctl.assert_not_called()

    def test_preflight_compares_and_does_not_execute(self):
        p = self.p
        p.STAGE.write_bytes(b"exit 99\n")
        p.LIVE = p.FOLDER/"target"
        p.LIVE.write_bytes(p.STAGE.read_bytes())
        run = p.subprocess.run
        def simulate(command, **kwargs):
            return run(command[command.index("/usr/bin/python3"):], **kwargs)
        with mock.patch.object(p.subprocess, "run", side_effect=simulate):
            p.preflight()
            p.LIVE.write_text("exit 98\n")
            with self.assertRaises(p.subprocess.CalledProcessError) as error:
                p.preflight()
            self.assertEqual(error.exception.returncode, 42)
