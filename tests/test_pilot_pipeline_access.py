"""Simulação do pipeline, sem dados de produção ou credenciais reais."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import MagicMock, patch


spec = importlib.util.spec_from_file_location(
    "pipeline", Path(__file__).resolve().parents[1] / "scripts/pilot-pipeline-access.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class PipelineCheck(unittest.TestCase):
    def setUp(self):
        self.root, self.writer = MagicMock(), MagicMock()
        self.identity = ("host", 3306, 1, "/db/")
        self.writer.fetchall.return_value = [self.identity + ("orbymon_writer@127.0.0.1",)]
        self.present = pilot.REQUIRED | pilot.PANEL
        self.private = "orby_threat_netmap_evidence"
        self.direct = {(table, right) for right, group in pilot.EXPECTED.items()
                       for table in self.present & group}
        self.priv = {"SELECT", "INSERT", "DELETE"}
        self.log = io.StringIO()

    def check(self, general=(), roles=(), columns=(), global_rights=(), extra=()):
        tables = [("orbymon", t) for t in self.present] + [("orbymon_private", self.private)]
        direct = [("orbymon", t, r, "NO") for t, r in self.direct]
        direct += [("orbymon_private", self.private, r, "NO") for r in self.priv]
        self.root.fetchall.side_effect = [
            [self.identity + ("root@localhost",)], roles, global_rights, columns,
            [("orbymon", r, "NO") for r in general], direct + list(extra), tables]
        with redirect_stdout(self.log):
            pilot.inspect(self.root, self.writer, "orbymon_writer")

    def test_general_rights_simulated_without_writes(self):
        self.direct.remove(("orby_attack_events", "UPDATE"))
        self.direct.remove(("orby_notify_incidents", "INSERT"))
        self.direct.remove(("orby_notify_incidents", "SELECT"))
        self.check(pilot.GENERAL)
        self.assertIn("2 GRANT e 1 REVOKE geral", self.log.getvalue())
        for cursor in (self.root, self.writer):
            queries = [c.args[0] for c in cursor.execute.call_args_list]
            self.assertEqual(queries[0], "START TRANSACTION READ ONLY")
            self.assertTrue(all(q.startswith("SELECT ") for q in queries[1:]))
        probes = [c.args[0] for c in self.writer.execute.call_args_list[2:]]
        self.assertTrue(all(q.endswith(" LIMIT 0") for q in probes))
        self.assertFalse(any(t in q for t in pilot.PANEL for q in probes))
        self.assertIn(f"SELECT * FROM orbymon_private.`{self.private}` LIMIT 0", probes)

    def test_restricted_and_missing_direct_privilege(self):
        def deny(sql, *args):
            if any(t in sql for t in pilot.PANEL):
                raise Exception(1142, "denied")

        with self.assertRaisesRegex(pilot.Stop, "administrativa ainda"):
            self.check()
        self.writer.execute.side_effect = deny
        self.check()
        self.assertIn("Leituras administrativas recusadas: 6", self.log.getvalue())
        self.assertIn("0 GRANT e 0 REVOKE geral", self.log.getvalue())
        self.direct.remove(("orby_attack_events", "UPDATE"))
        with self.assertRaisesRegex(pilot.Stop, "UPDATE.*orby_attack_events"):
            self.check({"SELECT"})

    def test_module_rights_masked_by_broad_access(self):
        self.direct.remove(("orby_f2_outbox", "UPDATE"))
        self.direct.remove(("orby_flow_minute", "DELETE"))
        with self.assertRaisesRegex(pilot.Stop, "UPDATE.*orby_f2_outbox.*DELETE.*orby_flow_minute"):
            self.check(pilot.GENERAL)

    def test_private_rights(self):
        self.priv.remove("DELETE")
        with self.assertRaisesRegex(pilot.Stop, "orby_threat_netmap_evidence.*DELETE"):
            self.check()
        self.priv.add("UPDATE")
        with self.assertRaisesRegex(pilot.Stop, "adicionais"):
            self.check()

    def test_unexpected_grants(self):
        for case in (dict(roles=[(1,)]), dict(global_rights=[(1,)]), dict(columns=[(1,)]),
                     dict(general=["DELETE"]), dict(extra=[("orbymon", "orby_health", "INSERT", "YES")]),
                     dict(extra=[("orbymon", "orby_admin_users", "SELECT", "NO")])):
            with self.subTest(case=case), self.assertRaises(pilot.Stop):
                self.check(**case)

    def test_identity_and_inventory(self):
        self.writer.fetchall.return_value = [self.identity + ("orbymon_writer@localhost",)]
        with self.assertRaisesRegex(pilot.Stop, "instância"):
            self.check()
        self.writer.fetchall.return_value = [self.identity + ("orbymon_writer@127.0.0.1",)]
        self.present.add("orby_local")
        with self.assertRaisesRegex(pilot.Stop, "inventário"):
            self.check()
        self.present.remove("orby_f4_outbox")
        with self.assertRaisesRegex(pilot.Stop, "esquema incompleto|Esquema incompleto"):
            self.check()

    def test_configuration(self):
        data = ("ORBYMON_DB_HOST=127.0.0.1\nORBYMON_DB_USER='orbymon_writer'\n"
                'ORBYMON_DB_NAME="orbymon"\nORBYMON_DB_PASSWORD=sample.25+=\n')
        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot.os, "fstat") as info:
            path = Path(tmp) / "pipeline.env"
            info.return_value.st_uid = 0
            info.return_value.st_mode = stat.S_IFREG | 0o640
            for invalid in (data.replace("127.0.0.1", "remote"), data + "ORBYMON_DB_PORT=1234",
                            data + data, data.replace("orbymon_writer", "root"),
                            data.replace("sample.25+=", "$(id)")):
                path.write_text(invalid)
                with self.assertRaises(pilot.Stop):
                    pilot.credentials(path)
            path.write_text(data)
            self.assertEqual(pilot.credentials(path), ("orbymon_writer", "sample.25+="))
            info.return_value.st_mode |= 0o004
            with self.assertRaises(pilot.Stop):
                pilot.credentials(path)

    def test_apply_requires_exclusive_mode_and_reviewed_count(self):
        for args in ([], ["--check", "--apply"], ["--apply"], ["--apply", "--expect-grants", "17"],
                     ["--check", "--expect-grants", "18"]):
            with patch("sys.argv", ["pilot", *args]), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as result:
                    pilot.main()
                self.assertEqual(result.exception.code, 2)


class PipelineMigration(unittest.TestCase):
    def setUp(self):
        self.root = MagicMock()
        self.root.fetchall.return_value = [(1,)]
        self.connect = MagicMock()
        direct = {t: rights - pilot.PILOT_ADDITIONS.get(t, set())
                  for t, rights in pilot.PILOT_RIGHTS.items()}
        private = "orby_threat_netmap_evidence"
        self.original = pilot.State(pilot.PILOT_TABLES | pilot.PANEL, {private}, pilot.GENERAL,
                                    {t: v for t, v in direct.items() if v}, {private: pilot.PRIVATE[private]})
        self.ready = self.original._replace(direct=pilot.PILOT_RIGHTS)
        self.final = self.ready._replace(general=set())

    def run_migration(self, checks, snapshots):
        with patch.object(pilot, "inspect", side_effect=checks), patch.object(
                pilot, "snapshot", side_effect=snapshots), patch.object(pilot, "backup") as self.backup, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            pilot.migrate(self.root, self.connect)

    def changes(self):
        return [c.args[0] for c in self.root.execute.call_args_list
                if c.args[0].startswith(("GRANT ", "REVOKE "))]

    def test_exact_plan_and_inverse(self):
        self.run_migration([self.original, self.final], [self.original, self.ready])
        self.assertEqual(self.connect.call_count, 2)
        self.backup.assert_called_once()
        plan = self.backup.call_args.args[0]
        self.assertEqual(self.changes(), [sql for sql, _ in plan])
        self.assertEqual(len(plan), 19)
        self.assertEqual(plan[-1], (f"REVOKE INSERT,SELECT,UPDATE ON orbymon.* FROM {pilot.ACCOUNT}",
                                    f"GRANT INSERT,SELECT,UPDATE ON orbymon.* TO {pilot.ACCOUNT}"))
        self.assertIn(f"GRANT UPDATE ON orbymon.orby_attack_events TO {pilot.ACCOUNT}", self.changes())
        self.assertTrue(all(sql.startswith("GRANT ") and "DELETE" not in sql for sql in self.changes()[:-1]))
        self.assertFalse(any("orbymon_private" in sql for sql in self.changes()))
        with tempfile.TemporaryDirectory() as folder, patch.object(
                pilot.tempfile, "mkdtemp", return_value=folder), redirect_stdout(io.StringIO()):
            pilot.backup(plan)
            path = Path(folder) / "restore.sql"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text().splitlines(), [sql + ";" for _, sql in reversed(plan)])

    def test_same_counts_different_permissions(self):
        direct = {t: set(v) for t, v in self.original.direct.items()}
        direct["orby_baseline"].remove("DELETE")
        direct["orby_filter_rules"].add("DELETE")
        with self.assertRaisesRegex(pilot.Stop, "orby_baseline"):
            self.run_migration([self.original._replace(direct=direct)], [])
        self.backup.assert_not_called()
        self.assertFalse(self.changes())

    def test_idempotent_and_locked(self):
        self.run_migration([self.final], [])
        self.backup.assert_not_called()
        self.root.fetchall.return_value = [(0,)]
        with self.assertRaisesRegex(pilot.Stop, "andamento"):
            self.run_migration([], [])
        self.assertFalse(self.changes())

    def test_inventory_drift_before_grant(self):
        with self.assertRaisesRegex(pilot.Stop, "mudaram"):
            self.run_migration([self.original], [self.ready])
        self.assertFalse(self.changes())

    def test_partial_grant_restores_only_new_rights(self):
        partial = self.original._replace(direct={**self.original.direct, "orby_attack_events": pilot.GENERAL})
        with self.assertRaisesRegex(pilot.Stop, "não confirmadas"):
            self.run_migration([self.original], [self.original, partial, partial, self.original])
        self.assertEqual(self.changes()[-1], f"REVOKE UPDATE ON orbymon.orby_attack_events FROM {pilot.ACCOUNT}")
        self.assertFalse(any("orbymon.*" in sql for sql in self.changes()))

    def test_revoke_failure_restores_general_first(self):
        with self.assertRaisesRegex(pilot.Stop, "conexão"):
            self.run_migration([self.original, pilot.Stop("conexão")],
                               [self.original, self.ready, self.final, self.ready, self.original])
        plan = self.backup.call_args.args[0]
        self.assertEqual(self.changes()[19:], [plan[-1][1]] +
                         [inverse for _, inverse in plan[:-1]])

    def test_failed_general_restore_does_not_remove_table_rights(self):
        with self.assertRaisesRegex(pilot.Stop, "Reversão não confirmada"):
            self.run_migration([self.original, pilot.Stop("falha")],
                               [self.original, self.ready, self.final, self.final])
        self.assertEqual(self.changes()[-1], f"GRANT INSERT,SELECT,UPDATE ON orbymon.* TO {pilot.ACCOUNT}")
        self.assertEqual(len(self.changes()), 20)
