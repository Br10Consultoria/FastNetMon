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
             patch.object(pilot, "prepared", return_value=True), patch.object(pilot, "ctl", return_value=""), \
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
        self.points = [dict(t=t, matched=False, opens=False, flows=8, bps=2000, pps=1, bpp=250, limit=10000, key="")
                       for t in self.times]
        self.rules = [dict(id=i, expr="any", direction="in", definition={"conditions": [{"metric": "pps"}], "consecutive": 3}) for i in range(1, 19)]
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
            with redirect_stdout(io.StringIO()), self.assertRaisesRegex(worker.Stop, "condição"):
                worker.evaluate({}, {}, None, self.rules, self.end)


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.base = 1798545600
        self.rule = dict(id=39, name="Regra piloto", expr="any", severity="high", direction="out",
                         definition={"conditions": [{"metric": "pps", "op": "gt", "value": 200}],
                                     "consecutive": 3, "per": "srcip", "logic": "and"})

    def test_all_keeps_processing_after_opening_and_rejects_mismatch(self):
        db = MagicMock()
        db.cursor.return_value.__enter__.return_value.fetchone.return_value = (0,)
        start = self.base + 5
        end = worker.candidates(start, start + 10)[0]
        files = {end - timedelta(minutes=i): ["a", "b"] for i in range(5, 0, -1)}
        rules = [dict(self.rule, id=i) for i in range(1, 19)]
        output = io.StringIO()
        with patch.object(worker.filters, "load_rules", return_value=rules), \
             patch.object(worker.filters.fq, "macros", return_value={}), \
             patch.object(worker, "capture", return_value=(files, [], "production")), \
             patch.object(worker.nf, "reader_identity", return_value="comparison"), \
             patch.object(worker.nf, "version", return_value=(1, 8, 1)), \
             patch.object(worker.filters, "measure") as measure, redirect_stdout(output):
            measure.return_value = dict(pps=201, flows=12, key="192.0.2.1")
            worker.review(db, {}, {}, None, None, start, start + 10)
            self.assertEqual(measure.call_count, 180)
            self.assertIn("Equivalentes=18/18", output.getvalue())
            self.assertIn("aberturas simuladas=18", output.getvalue())
            self.assertNotIn("192.0.2.1", output.getvalue())
            measure.side_effect = lambda *a, **kw: dict(pps=201, flows=12, key=worker.filters.fq.NFDUMP)
            with self.assertRaisesRegex(worker.Stop, "inconclusiva"):
                worker.review(db, {}, {}, None, None, start, start + 10)
            self.assertIn("Regra 18 DIVERGÊNCIA", output.getvalue())
            db.commit.assert_not_called()

    def test_relative_replay_excludes_target_and_future_and_respects_daily_span(self):
        minute = datetime(2026, 12, 29, 14, 28)
        rule = self.rule
        rule["definition"]["conditions"] = [
            dict(metric="pps", op="above_avg", window=15, value=100),
            dict(metric="pps", op="above_usual", window=7, value=100)]
        files = {minute + timedelta(minutes=i): [10 if i < 0 else 1000] for i in range(-15, 5)}
        for k in (1, 2):
            for i in range(-10, 15):
                files[minute - timedelta(days=k, minutes=-i)] = [20 if i <= 10 else 500]
        with patch.object(worker.filters, "measure", side_effect=lambda f, pair, *a, **kw: {"pps":pair[0]}):
            _, decisions = worker.relative_points(rule, {}, {}, None, files, [minute], 7)
            self.assertEqual(decisions, [([20, 40], True)])
            _, decisions = worker.relative_points(rule, {}, {}, None, files, [minute], 1)
            self.assertEqual(decisions[0][0], [20, None])

    def test_time_ambiguity(self):
        start = self.base
        self.assertEqual(len(worker.candidates(start + 5, start + 12)), 1)
        self.assertEqual(len(worker.candidates(start + 57, start + 64)), 2)
        self.assertEqual(len(worker.candidates(start + 58, start + 59)), 2)
        with self.assertRaises(worker.Stop):
            worker.candidates(start, start + 300)

    def test_root_review_never_enters_prepare_or_first_cycle(self):
        with patch.object(pilot.os, "geteuid", return_value=0), \
             patch.object(pilot, "previous_run", return_value=(123, 125)), \
             patch.dict(pilot.DOCTOR, report=MagicMock()), patch.object(pilot, "RUNTIME") as runtime, \
             patch.object(pilot, "cycle") as cycle, patch.object(pilot, "ctl") as ctl, \
             patch("sys.argv", ["pilot", "--review-rule", "39"]):
            runtime.stat.return_value.st_mtime = 125
            pilot.main()
            cycle.assert_called_once_with(("--review-rule", "39", "123", "125"))
            ctl.assert_not_called()
            with patch("sys.argv", ["pilot", "--review-all"]):
                pilot.main()
            cycle.assert_called_with(("--review-all", "123", "125"))
            with patch("sys.argv", ["pilot", "--review-relative"]):
                pilot.main()
            cycle.assert_called_with(("--review-relative", "123", "125"))
            ctl.assert_not_called()

    def test_previous_run_bounded_when_journal_missing(self):
        with patch.object(pilot, "RUNTIME") as folder, patch.object(pilot, "MODULE") as module, \
             patch.object(pilot, "same"), patch.dict(pilot.DOCTOR, command=MagicMock(side_effect=OSError)), \
             patch.object(pilot.time, "time", return_value=1500), redirect_stdout(io.StringIO()):
            folder.is_symlink.return_value = False
            folder.iterdir.return_value = [module]
            folder.stat.return_value = MagicMock(st_mtime=1400, st_mtime_ns=1400000000000, st_uid=0, st_mode=0o755)
            module.stat.return_value = MagicMock(st_mtime=1000, st_mtime_ns=1000000000000)
            self.assertEqual(pilot.previous_run(), (1260, 1400))
            folder.iterdir.return_value = [module, "unknown"]
            with self.assertRaises(pilot.Stop):
                pilot.previous_run()

    def test_matches_are_distinct_from_opening_and_groups_are_private(self):
        points = [dict(pps=p, flows=22, key="192.0.2.5", t=datetime(2026, 12, 29, 14, i),
                       matched=p > 200, opens=False) for i, p in enumerate((240, 1, 100, 12, 2))]
        out = io.StringIO()
        with redirect_stdout(out):
            worker.print_points(self.rule, points, {})
        self.assertIn("sequência=1/3", out.getvalue())
        self.assertIn("abertura=não", out.getvalue())
        self.assertNotIn("192.0.2.5", out.getvalue())

    def test_review_reads_only_and_checks_both_readers(self):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        end = worker.candidates(self.base + 5, self.base + 15)[0]
        files = {end - timedelta(minutes=5-i): ["file"] for i in range(5)}
        output = io.StringIO()
        with patch.object(worker.filters, "load_rules", return_value=[self.rule]), \
             patch.object(worker.filters.fq, "macros", return_value={}), \
             patch.object(worker, "capture", return_value=(files, [], "production")), \
             patch.object(worker.nf, "reader_identity", return_value="comparison"), \
             patch.object(worker.nf, "version", return_value=(1, 8, 1)), \
             patch.object(worker.filters, "measure") as measure, redirect_stdout(output):
            cur.fetchone.side_effect = [(0,), (0,), (0,), (self.base - 100,)]
            measure.return_value = dict(pps=201, flows=12, key="2001:db8::1")
            worker.review(db, {}, {}, None, 39, self.base + 5, self.base + 15)
            self.assertEqual(measure.call_count, 10)
            self.assertIn("abertura=sim", output.getvalue())
            self.assertNotIn("2001:db8", output.getvalue())
            db.commit.assert_not_called()
            self.assertTrue(all(c.args[0].startswith("SELECT ") for c in cur.execute.call_args_list))
            cur.fetchone.side_effect = [(0,), (0,), (0,), (self.base - 100,)]
            measure.side_effect = [dict(pps=p, flows=12, key="one") for p in [201]*5 + [199]*5]
            with self.assertRaisesRegex(worker.Stop, "inconclusiva"):
                worker.review(db, {}, {}, None, 39, self.base + 5, self.base + 15)
            self.assertIn("DIVERGÊNCIA", output.getvalue())

    def test_read_only_dispatch(self):
        db = MagicMock()
        cur = db.__enter__.return_value.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = ("orbymon_writer@127.0.0.1", worker.datetime.now(worker.timezone.utc).replace(tzinfo=None))
        env = dict(ORBYMON_DB_HOST="127.0.0.1", ORBYMON_DB_NAME="orbymon", ORBYMON_DB_USER="orbymon_writer",
                   ORBYMON_DB_PORT="3306")
        with patch.dict(worker.os.environ, env), patch.object(worker.os, "geteuid", return_value=123), \
             patch.object(worker.mysql_sink, "connection_from_env", return_value=db), \
             patch.object(worker.nf, "version", return_value=(1, 7, 11)), \
             patch.object(worker.bidir_config, "read_config", return_value={"source": "huawei", "cgnat_profile_path": "test"}), \
             patch.object(worker.bidir_config, "load_profile"), patch.object(worker, "record") as record, \
             patch.object(worker, "review") as review, patch("sys.argv", ["-", "archive", "--review-rule", "39", "1", "2"]):
            with patch.object(Path, "stat", return_value=MagicMock(st_ctime=-10)):
                worker.main()
            self.assertEqual(cur.execute.call_args_list[0].args, ("START TRANSACTION READ ONLY",))
            review.assert_called_once()
            record.assert_not_called()


class TelnetReviewTest(unittest.TestCase):
    def test_private_counts_and_repeated_destinations(self):
        t = datetime(2026, 12, 29, 14, 28)
        src = "2001:db8::1"
        point = dict(t=t, key=src, flows=3, pps=3072/60, matched=True)
        csv = ("firstSeen,srcAddr,dstAddr,dstPort,inPackets\n"
                ",2001:db8::1,2001:db8::2,23,1024\n"
                ",2001:db8::1,2001:db8::2,2323,1024\n"
                ",2001:db8::1,2001:db8::3,23,1024\n")
        with patch.object(worker.filters.fq, "_run", return_value=csv) as run:
            records = worker.telnet_records("/flows", {t:["a","b"]}, "proto tcp", [point, {"matched":False}])
            run.assert_called_once()
            self.assertIn("src ip 2001:db8::1", run.call_args.args[0][-1])
            out = io.StringIO()
            with redirect_stdout(out):
                worker.print_telnet(records, {src:1})
            self.assertNotIn("2001:", out.getvalue())
            self.assertIn("porta 23=2, porta 2323=1, destinos distintos=2, máximo de fluxos por destino=2", out.getvalue())
            for field, bad in (("flows", 2), ("pps", 100), ("key", "2001:db8::9")):
                with self.assertRaises(worker.Stop):
                    worker.telnet_records("/flows", {t:["a","b"]}, "proto tcp", [{**point, field:bad}])


observer = module("pilot-soc-observer")


class ObserverTests(unittest.TestCase):
    def test_daily_reference_warms_and_expires(self):
        from collections import OrderedDict
        rule = {"definition": {"logic": "and", "conditions": [
            dict(op="above_usual", metric="pps", window=7, value=100)]}}
        minute = datetime(2027, 1, 7, 14)
        past = OrderedDict()
        for k in [8, 1]:
            for i in range(-10, 11):
                past[minute - timedelta(days=k) + timedelta(minutes=i)] = dict(pps=10)
        sample = dict(pps=100)
        self.assertEqual(observer.assess(rule, minute, sample, past, 0), (0, False, 21, 147))
        self.assertEqual(len(past), 22)
        for i in range(-10, 11):
            past[minute - timedelta(days=2) + timedelta(minutes=i)] = dict(pps=10)
        self.assertEqual(observer.assess(rule, minute, sample, past, 0), (1, True, 42, 147))

    def test_compare_rejects_different_keys_and_discards_addresses(self):
        rule = dict(id=1, definition={"conditions": [{"metric": "pps"}]})
        row = dict(key="192.0.2.10", flows=1, pps=15, bps=8000, bpp=64)
        with patch.object(observer.filters.fq, "NFDUMP", observer.READERS[0]), \
             patch.object(observer.filters, "measure", return_value=row) as measure:
            self.assertNotIn("key", observer.compare([rule], {1:"any"}, ["a","b"])[1])
            measure.side_effect = [row, dict(row, key="192.0.2.11")]
            with self.assertRaises(observer.Stop):
                observer.compare([rule], {1:"any"}, ["a","b"])
            self.assertEqual(observer.filters.fq.NFDUMP, observer.READERS[0])

    def test_bundle_only_launches_observer(self):
        original = tempfile.NamedTemporaryFile
        def inspect(args, **kwargs):
            self.assertIn("IPAddressDeny=any", args)
            self.assertIn("RuntimeMaxSec=8d", args)
            path = next(v.split(":")[1] for v in args if v.startswith("LoadCredential="))
            with pilot.zipfile.ZipFile(path) as package:
                self.assertEqual(package.read("__main__.py"), (pilot.HERE / "pilot-soc-observer.py").read_bytes())
                self.assertNotIn("pilot-filter-cycle.py", package.namelist())
        with patch.object(pilot.tempfile, "NamedTemporaryFile", lambda **kw: original()), \
             patch.object(pilot.subprocess, "run", side_effect=inspect) as run:
            pilot.observer()
            run.assert_called_once()
