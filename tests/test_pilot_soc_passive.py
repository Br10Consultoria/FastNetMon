"""Primeira avaliação do piloto, sem acesso ao systemd ou ao banco de produção."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


pilot = module("pilot-soc-passive")
worker = module("pilot-filter-cycle")


class PilotTest(unittest.TestCase):
    def setUp(self):
        output = redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_prepare_twice_and_rollback_preserve_local_files(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot, "wait_for_health") as wait:
            base = Path(tmp)
            drop = base / "unit" / "99-pilot.conf"
            mod = base / "run" / "health.py"
            with patch.multiple(pilot, RUNTIME=mod.parent, MODULE=mod, DROP=drop), \
                 patch.object(pilot, "ctl") as ctl, patch.object(pilot, "show", return_value={}), \
                 patch.object(pilot, "loaded", return_value=True), patch.object(pilot, "directory",
                    side_effect=lambda path: path.mkdir(exist_ok=True)), patch.object(pilot, "same",
                    side_effect=lambda path, content: self.assertEqual(path.read_bytes(), content)):
                pilot.prepare()
                pilot.prepare()
                ctl.assert_called_once_with("daemon-reload")
                wait.assert_called_once()
                self.assertEqual(drop.read_bytes(), pilot.CONFIG)
                self.assertEqual(mod.read_bytes(), (pilot.SOURCE / "health.py").read_bytes())
                other = drop.parent / "local.conf"
                other.write_text("custom")
                pilot.rollback()
                self.assertFalse(drop.exists())
                self.assertEqual(other.read_text(), "custom")
                self.assertTrue(all(c.args == ("daemon-reload",) for c in ctl.call_args_list))

    def test_unknown_drop_in_cannot_be_unlinked(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot, "ctl") as ctl:
            path = Path(tmp) / "local"
            path.write_text("custom")
            with patch.object(pilot, "DROP", path), self.assertRaises(pilot.Stop):
                pilot.rollback()
            self.assertEqual(path.read_text(), "custom")
            ctl.assert_not_called()

    def test_rollback_if_reload_did_not_load_expected_bind(self):
        with patch.object(pilot, "prepared", side_effect=[False, False]), patch.object(pilot, "publish"), \
             patch.object(pilot, "ctl"), patch.object(pilot, "rollback") as rollback, \
             patch.object(pilot, "directory"), self.assertRaises(pilot.Stop):
            pilot.prepare()
        rollback.assert_called_once()

    def test_first_cycle_stops_if_health_does_not_confirm(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot.os, "geteuid", return_value=0), \
             patch.object(pilot, "preflight"), patch.object(pilot, "check_empty"), \
             patch.object(pilot, "prepared", return_value=True), \
             patch.dict(pilot.DOCTOR, sql=lambda query: "0"), patch.object(pilot.time, "sleep"), \
             patch.object(pilot, "cycle") as run, patch("sys.argv", ["pilot", "--first-cycle"]), \
             patch.object(pilot, "open", return_value=(Path(tmp) / "lock").open("a")), \
             self.assertRaisesRegex(pilot.Stop, "não confirmou"):
            pilot.main()
        run.assert_not_called()

    def test_refuse_active_filter_timer(self):
        state = {"ActiveState": "active", "UnitFileState": "enabled", "LoadState": "loaded"}
        with patch.dict(pilot.DOCTOR, installed_modules=lambda: (1, "=fb35af2" * 6)), \
             patch.object(pilot, "show", return_value=state), self.assertRaisesRegex(pilot.Stop, "timer"):
            pilot.preflight()


class FirstCycleTest(unittest.TestCase):
    def setUp(self):
        self.end = datetime(2026, 12, 29, 14, 30)
        self.times = [self.end - timedelta(minutes=i) for i in range(5, 0, -1)]
        self.points = [dict(t=t, matched=False, flows=8, bps=2000, pps=1, bpp=250, limit=10000, key="")
                       for t in self.times]
        self.rules = [dict(id=i, expr="any", direction="in", definition={}) for i in range(1, 19)]
        self.batch = {rule["id"]: self.points for rule in self.rules}

    def test_single_transaction_insert_only(self):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        with patch.object(worker, "fresh_rules", return_value=self.rules):
            worker.record(db, self.rules, self.batch)
        db.commit.assert_called_once()
        db.rollback.assert_not_called()
        self.assertEqual(cur.executemany.call_count, 18)
        for call in cur.executemany.call_args_list:
            self.assertTrue(call.args[0].startswith("INSERT INTO orby_filter_rule_samples"))
            self.assertEqual(len(call.args[1]), 5)
        writes = cur.execute.call_args_list[2:]
        self.assertEqual(len(writes), 18)
        self.assertTrue(all(c.args[0].startswith("INSERT INTO orby_filter_rule_state") for c in writes))

    def test_no_partial_commit_or_replay(self):
        db = MagicMock()
        self.batch[18] = []
        with patch.object(worker, "fresh_rules", return_value=self.rules), self.assertRaises(worker.Stop):
            worker.record(db, self.rules, self.batch)
        db.rollback.assert_called_once()
        db.commit.assert_not_called()
        for row in [(1, 0, 0), (0, 1, 0), (0, 0, 1)]:
            cur = MagicMock()
            cur.fetchone.return_value = row
            with patch.object(worker.filters, "load_rules", return_value=self.rules), self.assertRaises(worker.Stop):
                worker.fresh_rules(cur)

    def test_missing_or_changed_files_and_matches(self):
        files = {t: ["first", "second"] for t in self.times}
        with patch.object(worker.filters, "minute_files", return_value=dict(list(files.items())[1:])), \
             self.assertRaisesRegex(worker.Stop, "Cobertura"):
            worker.capture(Path("/tmp"), self.end)
        with patch.object(worker.filters.fq, "macros"), patch.object(worker, "capture") as capture, \
             patch.object(worker.filters, "simulate", return_value=self.points):
            capture.side_effect = [(files, 1), (files, 2)]
            with self.assertRaisesRegex(worker.Stop, "mudaram"):
                worker.evaluate({}, {}, None, self.rules, self.end)
            capture.side_effect = [(files, 1)]
            self.points[2]["matched"] = True
            with self.assertRaisesRegex(worker.Stop, "condição"):
                worker.evaluate({}, {}, None, self.rules, self.end)
