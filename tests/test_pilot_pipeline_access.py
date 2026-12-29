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
        self.check()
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

    def test_no_apply_option(self):
        with patch("sys.argv", ["pilot", "--check", "--apply"]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                pilot.main()
        self.assertEqual(result.exception.code, 2)
