"""Regressões do piloto passivo. Sem rede, envio, systemd ou privilégios de root."""
from contextlib import redirect_stdout
from datetime import datetime
import importlib.util
import io
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fmn_filters import attack_analysis, behavior_long, filter_rules, health, mitigation

ROOT = Path(__file__).resolve().parents[1]


def script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


access = script("db-access")
doctor = script("orbyflow-doctor")


class ScheduleTests(unittest.TestCase):
    def test_new_snapshot_and_timeout(self):
        end = datetime(2026, 12, 4, 16)
        for answers in ([(1,)], [None, (1,)], [None] * 4):
            db, sleep = MagicMock(), MagicMock()
            db.cursor.return_value.__enter__.return_value.fetchone.side_effect = answers
            with patch.object(behavior_long, "end_hour", return_value=end), patch.object(behavior_long, "run") as run:
                behavior_long.run_scheduled(db, sleep=sleep)
                run.assert_called_once_with(db, end=end)
            self.assertEqual(db.rollback.call_count, len(answers))
            self.assertEqual(sleep.call_count, len(answers) - 1)

    def test_hour_is_due_after_producer_and_correlation(self):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = (None,)
        cur.fetchall.return_value = []
        for minute, h1, h24 in [(16, 15, 15), (17, 16, 15), (21, 16, 16)]:
            result = health.check_behavior(db, datetime(2026, 12, 4, 16, minute),
                                           lambda _: "LoadState=loaded\nActiveState=active")
            for item, hour in zip(result, (h1, h24), strict=True):
                self.assertIn(f"{hour}:00:00", item["detail"])
                self.assertEqual(item["status"], health.WARN)

    def test_filter_health_disabled_is_pending_and_errors_remain_visible(self):
        cur = MagicMock()
        cur.fetchone.return_value = (None,)
        for disabled, error, expected in [(True, None, health.UNKNOWN), (True, "erro", health.WARN),
                                          (False, None, health.WARN)]:
            cur.fetchall.side_effect = lambda: [("regra", None, error)] if "FROM orby_filter_rules" in cur.execute.call_args.args[0] else []
            items = health.check_db(cur, {"source": "huawei"}, datetime(2026, 12, 4, 16),
                                    a10_on=False, filters_idle=disabled)
            self.assertEqual(next(i["status"] for i in items if i["key"] == "filter_rules"), expected)


class PassiveTests(unittest.TestCase):
    def test_old_timer_argument_does_not_load_telegram_or_send(self):
        with patch("fmn_filters.bidir_config.read_config"), patch("fmn_filters.bidir_config.load_profile"), \
             patch("fmn_filters.mysql_sink.connection_from_env") as connect, \
             patch("fmn_filters.admin.config_store.read_env") as credentials, \
             patch.object(filter_rules, "run", return_value=([], 0)) as run:
            self.assertEqual(filter_rules.main(["--telegram-env", "unused"]), 0)
            credentials.assert_not_called()
            self.assertFalse(run.call_args.kwargs)
            connect.return_value.close.assert_called_once()

    def test_no_indirect_notification_or_mitigation(self):
        cur = MagicMock()
        self.assertFalse(attack_analysis.should_notify(cur, {"detection": "filter"}, None))
        cur.execute.assert_not_called()
        mitigation.candidates(cur, {"trigger": {}}, None)
        self.assertIn("detection<>'filter'", cur.execute.call_args.args[0])

    def test_units_do_not_activate_timers(self):
        units = ROOT / "deploy/systemd"
        self.assertIn("*:18:00 UTC", (units / "orbymon-behavior-long.timer").read_text())
        self.assertNotIn("--telegram", (units / "orbymon-filter-rules.service").read_text())
        for path in ("setup-filter-rules.sh", "setup-passive-soc.sh"):
            self.assertNotRegex((ROOT / "scripts" / path).read_text(), r"systemctl\s+(start|restart|enable)")
        self.assertIn("cmp -s", (ROOT / "scripts/setup-passive-soc.sh").read_text())


class GrantsTests(unittest.TestCase):
    def test_dashboard_tables_in_read_catalog(self):
        names = set()
        for file in (ROOT / "grafana/dashboards").glob("*.json"):
            names.update(re.findall(r"(?i)\b(?:from|join) (orby_[a-z0-9_]+)", file.read_text()))
        self.assertIn("orby_attack_analysis", names)
        self.assertFalse(names - access.GRAFANA)

    def test_new_tables_and_sensitive_data_are_not_inherited(self):
        present = {"orby_admin_users", "orby_admin_audit", "orby_future", "orby_ip_pairs_minute"}
        for role in ("writer", "grafana"):
            changes = list(access.plan(role, "local", present, set(), {}, True))
            self.assertEqual(len(changes), 1)
            self.assertIn("orbymon.orby_ip_pairs_minute", changes[0][0])
            self.assertEqual("INSERT" in changes[0][0], role == "writer")

    def test_migration_preserves_direct_rights_and_does_not_expand_privileges(self):
        table = "orby_ip_pairs_minute"
        changes = list(access.plan("writer", "local", {table}, {"SELECT", "UPDATE"}, {table: {"SELECT"}}, False))
        self.assertEqual(len(changes), 2)
        self.assertTrue(changes[0][0].startswith("GRANT UPDATE ON orbymon.orby_ip_pairs_minute"))
        self.assertTrue(changes[0][1].startswith("REVOKE UPDATE ON"))
        self.assertTrue(changes[1][1].startswith("GRANT SELECT,UPDATE ON orbymon.*"))
        self.assertEqual(list(access.plan("writer", "local", {table}, set(), {}, False)), [])

    def test_refuse_to_overwrite_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "restore.sql"
            path.write_text("original")
            def query(stmt):
                if "information_schema.TABLES" in stmt:
                    return [["orby_admin_users"], ["orby_attack_events"], ["orby_health"]]
                if "mysql.user" in stmt:
                    return [["orbymon_writer"]]
                if "SCHEMA_PRIVILEGES" in stmt:
                    return [["SELECT"]]
                self.assertIn("TABLE_PRIVILEGES", stmt)
                return []
            with patch.object(access, "query", side_effect=query), patch("sys.argv", ["db-access", "--restrict", str(path)]):
                with self.assertRaises(FileExistsError):
                    access.main()
            self.assertEqual(path.read_text(), "original")


class DoctorTests(unittest.TestCase):
    def test_private_errors_are_discarded(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = doctor.report("consulta", MagicMock(side_effect=RuntimeError("segredo")), failure=2)
        self.assertEqual(result, 2)
        self.assertNotIn("segredo", output.getvalue())

    def test_sql_checks_read_only(self):
        with patch.object(doctor, "command", side_effect=["11.4.14-MariaDB", "69", "3 1 0 0 20", "1 0 901"]) as cmd:
            self.assertEqual(doctor.database()[0], 0)
            self.assertEqual(doctor.health()[0], 1)
            self.assertEqual(doctor.queue("f2")[0], 1)
            for call in cmd.call_args_list:
                self.assertIn("--protocol=socket", call.args)
                self.assertTrue(call.args[-2].startswith("SET STATEMENT max_statement_time=5 FOR SELECT "))

    def test_clickhouse_local_reader_and_no_raw_response(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(doctor, "ETC", Path(folder)), \
             patch.object(doctor, "HTTPConnection") as connect:
            (Path(folder) / "clickhouse-reader.env").write_text("ORBYMON_CH_PASSWORD=test-only\n")
            con = connect.return_value
            response = con.getresponse.return_value
            response.status = 200
            response.read.return_value = b"3067256\t3268569\n"
            self.assertEqual(doctor.clickhouse(), (0, "3067256 fluxos, 3268569 pares"))
            connect.assert_called_once_with("127.0.0.1", 8123, timeout=5)
            self.assertTrue(con.request.call_args.kwargs["body"].startswith("SELECT "))
            self.assertEqual(con.request.call_args.kwargs["headers"]["X-ClickHouse-User"], "orbyflow_reader")
            con.close.assert_called_once()

    def test_passive_mode_checks_pending_actions_and_bgp(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(doctor, "ETC", Path(folder)), \
             patch.object(doctor, "command", return_value="ActiveState=inactive\nUnitFileState=disabled"), \
             patch.object(doctor, "sql", return_value="0") as sql:
            config = Path(folder) / "mitigation.json"
            config.write_text('{"mode":"simulate"}')
            self.assertEqual(doctor.mitigation()[0], 0)
            sql.return_value = "1"
            self.assertEqual(doctor.mitigation()[0], 2)
            sql.return_value = "0"
            config.write_text('{"mode":"simulate","bgp":{"enabled":true}}')
            self.assertEqual(doctor.mitigation()[0], 2)

    def test_timer_disabled_and_calendar_overrides(self):
        with patch.object(doctor, "command") as cmd:
            cmd.return_value = "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled"
            self.assertEqual(doctor.unit("orbymon-filter-rules.timer")[0], 1)
            for calendar, level in (("*:13:40 UTC", 1), ("*:18:00 UTC", 0)):
                cmd.return_value = "LoadState=loaded\nActiveState=active\nTimersCalendar={ OnCalendar=*-*-* " + calendar + " }"
                self.assertEqual(doctor.unit("orbymon-behavior-long.timer")[0], level)

    def test_filter_categories_and_privacy(self):
        data = "1\trecentes\n2\tsem janela\n3\tatrasadas\n4\tno futuro\n5\terro"
        with patch.object(doctor, "sql", return_value=data) as sql:
            level, message = doctor.filters()
            self.assertEqual(level, doctor.REVIEW)
            self.assertIn("ligadas=5", message)
            self.assertIn("IDs com erro=5", message)
            for group in ("recentes", "sem janela", "atrasadas", "no futuro", "erro"):
                self.assertIn(group + "=1", message)
            statement = sql.call_args.args[0]
            self.assertLess(statement.index("last_error"), statement.index("last_bucket IS NULL"))
            self.assertNotIn("r.expr", statement)
            sql.return_value = "36\trecentes"
            self.assertEqual(doctor.filters()[0], doctor.OK)

    def test_ingestion_age(self):
        for response, level in (("32 57", 0), ("0 600", 0), ("-1 1", 1), ("601 1", 1), ("NULL 1", 1)):
            with patch.object(doctor, "sql", return_value=response) as sql:
                self.assertEqual(doctor.ingestion()[0], level)
                self.assertEqual(sql.call_args.args[0].count("UNIX_TIMESTAMP(MAX(ingested_at))"), 2)

    def test_soc_health_keys_without_details(self):
        with patch.object(doctor, "sql", return_value="filter_rules\twarn\t719\t36\nbehavior:long\tcrit\t1\t37") as sql:
            level, message = doctor.health_alerts()
            self.assertEqual(level, doctor.CRITICAL)
            self.assertIn("filter_rules=warn", message)
            self.assertIn("behavior:long=crit", message)
            self.assertNotIn("detail", sql.call_args.args[0])
            self.assertNotIn("value", sql.call_args.args[0])

    def test_service_flags_no_execstart_disclosure(self):
        base = "LoadState=loaded\nNeedDaemonReload=no\nExecStart=python -m fmn_filters.filter_rules"
        for flags, expected in (("", 0), (" --telegram-env /secret", 1), (" --notify-only", 1),
                                ("\nDropInPaths=/secret", 1)):
            with patch.object(doctor, "command", return_value=base + flags):
                level, message = doctor.filter_service()
                self.assertEqual(level, expected)
                self.assertNotIn("secret", message)

    def test_soc_does_not_start_services_or_notify(self):
        def command(*args):
            if args[0] == "mariadb":
                return ""
            return "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled"

        with patch.object(doctor, "command", side_effect=command) as cmd, \
             patch.object(doctor, "HTTPConnection") as network, patch("sys.argv", ["doctor", "--soc"]), \
             patch.object(doctor, "ETC", Path("/nonexistent")), redirect_stdout(io.StringIO()):
            self.assertEqual(doctor.main(), doctor.CRITICAL)
            network.assert_not_called()
            for call in cmd.call_args_list:
                if call.args[0] == "mariadb":
                    self.assertRegex(call.args[-2], r"^SET STATEMENT max_statement_time=5 FOR SELECT\s")
                else:
                    self.assertEqual(call.args[:2], ("systemctl", "show"))

    def test_hourly_deadline_and_real_gaps(self):
        end = datetime(2026, 12, 29, 14)
        from datetime import timedelta

        def check(minute, indices):
            rows = "\n".join(f"{end-timedelta(hours=i)}\t{end-timedelta(hours=i, minutes=-14)}" for i in indices)
            with patch.object(doctor, "sql", side_effect=[str(end.replace(minute=minute)), rows]):
                return doctor.hourly_windows()

        for minute in (11, 13, 16):
            level, message = check(minute, range(1, 7))
            self.assertEqual(level, doctor.OK)
            self.assertIn("6/6 até 2026-12-29 13:00", message)
        self.assertEqual(check(17, range(1, 7))[0], doctor.REVIEW)
        self.assertEqual(check(17, range(2, 7))[0], doctor.CRITICAL)
        self.assertEqual(check(17, [0, 1, 3, 4, 5, 6])[0], doctor.REVIEW)
        self.assertEqual(check(17, range(6))[0], doctor.OK)
        self.assertEqual(check(17, range(-1, 6))[0], doctor.REVIEW)

    def test_behavior_timers_require_exact_certified_schedules(self):
        def timer(minute):
            return f"ActiveState=active\nTimersCalendar={{ OnCalendar=*-*-* *:{minute}:00 UTC ; next_elapse=... }}"
        with patch.object(doctor, "command", side_effect=[timer(14), timer(18)]):
            self.assertEqual(doctor.passive_timers()[0], doctor.OK)
        for wrong in (timer(13), timer(14) + timer(14), timer(14).replace("=active", "=inactive")):
            with patch.object(doctor, "command", side_effect=[wrong, timer(18)]):
                self.assertEqual(doctor.passive_timers()[0], doctor.REVIEW)

    def test_installed_profile_distinguishes_custom_and_legacy(self):
        base = ROOT / "src/fmn_filters"
        units = ROOT / "deploy/systemd"
        self.assertEqual(doctor.installed_modules(ROOT, units)[0], doctor.OK)
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            local = tmp / "src/fmn_filters"
            local.mkdir(parents=True)
            (local / "health.py").write_bytes((base / "health.py").read_bytes())
            (local / "filter_rules.py").write_bytes(b"custom")
            with patch.dict(doctor.LEGACY_SOC, {"health.py": doctor.sha256((base / "health.py").read_bytes()).hexdigest()}):
                level, detail = doctor.installed_modules(tmp, units)
            self.assertEqual(level, doctor.REVIEW)
            self.assertIn("health.py=fb35af2", detail)
            self.assertIn("filter_rules.py=revisar", detail)
            self.assertNotIn("custom", detail)

    def test_history_flags_old_closed_incidents_and_late_hours(self):
        with patch.object(doctor, "sql", return_value="18 270 0 2"):
            level, detail = doctor.filter_history()
            self.assertEqual(level, doctor.REVIEW)
            self.assertIn("2 encerrados", detail)
        rows = "\n".join(f"2026-12-29 {h:02}:00:00\t2026-12-29 {h:02}:18:00" for h in range(9, 15))
        with patch.object(doctor, "sql", side_effect=["2026-12-29 14:20:00", rows]):
            level, detail = doctor.hourly_windows()
            self.assertEqual(level, doctor.REVIEW)
            self.assertIn("6/6", detail)
            self.assertIn("após :17", detail)
