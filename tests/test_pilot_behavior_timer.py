"""Piloto da correlação horária. Unidades em diretório temporário e systemd simulado."""
import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pilot_timer", ROOT / "scripts/pilot-behavior-timer.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
NEW = (ROOT / "deploy/systemd" / pilot.UNIT).read_bytes()
OLD = NEW.replace(pilot.AFTER.encode(), pilot.BEFORE.encode())


class PilotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.timer = Path(folder.name) / pilot.UNIT
        self.backup = Path(folder.name) / "backup"
        self.timer.write_bytes(OLD)
        self.overrides = {}
        self.calls = []
        self.history = MagicMock()
        replacements = patch.multiple(pilot, TARGET=self.timer, BACKUP=self.backup, ctl=self.systemctl,
                                      check_history=self.history)
        replacements.start()
        self.addCleanup(replacements.stop)

    def systemctl(self, *args):
        if args[0] == "show":
            expected = pilot.AFTER if self.timer.read_bytes() == NEW else pilot.BEFORE
            props = dict(ActiveState="active", UnitFileState="enabled", NeedDaemonReload="no",
                         FragmentPath=str(self.timer))
            if args[1] != pilot.UNIT:
                expected = "*-*-* *:14:00 UTC"
            props["TimersCalendar"] = "{ OnCalendar=" + expected + " ; next_elapse=... }"
            if args[1] == pilot.UNIT:
                props.update(self.overrides)
            return "\n".join(f"{k}={v}" for k, v in props.items())
        self.calls.append(args)
        if getattr(self, "restart_failure", False) and args[0] == "restart":
            self.restart_failure = False
            raise subprocess.CalledProcessError(1, args)

    def run_mode(self, mode):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            pilot.execute(mode)

    def test_check_apply_repeat_and_rollback(self):
        self.run_mode("check")
        self.assertEqual(self.calls, [])
        self.assertFalse(self.backup.exists())
        self.run_mode("apply")
        self.assertEqual(self.timer.read_bytes(), NEW)
        self.assertEqual(self.backup.read_bytes(), OLD)
        self.assertEqual(self.timer.stat().st_mode & 0o777, 0o644)
        self.run_mode("apply")
        self.assertEqual(self.calls, [("daemon-reload",), ("restart", pilot.UNIT)])
        self.history.side_effect = RuntimeError("banco indisponível")
        self.run_mode("rollback")
        self.assertEqual(self.timer.read_bytes(), OLD)
        self.assertEqual(self.calls, [("daemon-reload",), ("restart", pilot.UNIT)] * 2)

    def test_block_override_or_disabled_timer(self):
        for key, value in (("DropInPaths", "/local.conf"), ("ActiveState", "inactive"),
                           ("UnitFileState", "disabled"), ("NeedDaemonReload", "yes")):
            self.overrides = {key: value}
            with self.assertRaises(ValueError):
                self.run_mode("apply")
        self.assertEqual(self.calls, [])
        self.assertFalse(self.backup.exists())

    def test_custom_file_and_mask_preserved(self):
        self.timer.write_bytes(b"custom")
        with self.assertRaises(ValueError):
            self.run_mode("apply")
        self.assertEqual(self.timer.read_bytes(), b"custom")
        self.timer.unlink()
        self.timer.symlink_to("/dev/null")
        with self.assertRaises(ValueError):
            self.run_mode("apply")
        self.assertTrue(self.timer.is_symlink())
        self.assertFalse(self.calls)

    def test_incomplete_preflight_and_bad_backup(self):
        self.history.side_effect = subprocess.CalledProcessError(1, "systemd-run")
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_mode("apply")
        self.history.side_effect = None
        self.backup.write_bytes(b"custom")
        with self.assertRaises(ValueError):
            self.run_mode("apply")
        self.assertEqual(self.timer.read_bytes(), OLD)
        self.assertEqual(self.backup.read_bytes(), b"custom")
        self.assertEqual(self.calls, [])

    def test_automatic_recovery_after_restart_failure(self):
        self.restart_failure = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_mode("apply")
        self.assertEqual(self.timer.read_bytes(), OLD)
        self.assertEqual(self.calls, [("daemon-reload",), ("restart", pilot.UNIT)] * 2)


class PreflightTests(unittest.TestCase):
    def test_simulate_latest_and_block_stale_or_gapped_data(self):
        latest = datetime(2026, 12, 28, 22)
        for expected, state, blocked in [(latest, "complete", False), (latest, "gap", True),
                                         (latest + timedelta(hours=1), "complete", True)]:
            db = MagicMock()
            cur = db.__enter__.return_value.cursor.return_value.__enter__.return_value
            cur.fetchone.return_value = (latest,)
            with patch("fmn_filters.mysql_sink.connection_from_env", return_value=db), \
                    patch("fmn_filters.behavior_long.end_hour", return_value=expected), \
                    patch("fmn_filters.behavior_long.run", return_value=[
                        (6, state, 6, 0), (24, "warming", 10, 0)]) as run, \
                    patch("sys.path", list(sys.path)):
                if blocked:
                    with self.assertRaises(SystemExit):
                        exec(pilot.PREFLIGHT, {})
                else:
                    exec(pilot.PREFLIGHT, {})
                run.assert_called_once_with(db.__enter__.return_value, end=latest, dry_run=True)
                self.assertEqual(cur.execute.call_args_list[0].args[0], "START TRANSACTION READ ONLY")
