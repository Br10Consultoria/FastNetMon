"""Diagnóstico do painel sem MariaDB, arquivos reais do piloto ou acesso de root."""
from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location(
    "pilot_admin", Path(__file__).resolve().parents[1] / "scripts/pilot-admin-access.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class AdminCheck(unittest.TestCase):
    def setUp(self):
        self.root = MagicMock()
        self.admin = MagicMock()
        self.identity = ("host", 3306, 1, "/db/")
        self.admin.fetchall.return_value = [self.identity + ("orbymon_admin@127.0.0.1",)]
        self.writes = [(t, right, "NO") for t, rights in pilot.AUTH_WRITES.items() for right in rights]
        self.tables = [("orbymon", t) for t in pilot.REQUIRED | {"orby_behavior_chunks"}]
        self.tables.append(("orbymon_private", "orby_cgnat_private_windows"))
        self.log = io.StringIO()

    def run_check(self, broad=True, extra=(), roles=(), columns=()):
        self.root.fetchall.side_effect = [
            [self.identity + ("root@localhost",)], roles, [], [("SELECT", "NO")] if broad else [],
            self.writes + list(extra), columns, self.tables]
        with redirect_stdout(self.log):
            pilot.check(self.root, self.admin)

    def test_plan_only_with_preserved_column_and_private_access(self):
        self.run_check(columns=[("orby_reputation_sources", "last_ok", "UPDATE", "NO")])
        self.assertIn("6 concessões SELECT e 1 revogação geral", self.log.getvalue())
        self.assertIn("orby_behavior_chunks", self.log.getvalue())
        for cursor in (self.root, self.admin):
            queries = [c.args[0] for c in cursor.execute.call_args_list]
            self.assertEqual(queries[0], "START TRANSACTION READ ONLY")
            self.assertTrue(all(q.startswith("SELECT ") for q in queries[1:]))
        probes = [c.args[0] for c in self.admin.execute.call_args_list[2:]]
        self.assertTrue(all(q.endswith(" LIMIT 0") for q in probes))
        self.assertIn("SELECT * FROM orbymon_private.`orby_cgnat_private_windows` LIMIT 0", probes)
        self.assertFalse(any("orby_behavior_chunks" in q for q in probes))

    def test_restricted_requires_direct_reads(self):
        with self.assertRaisesRegex(pilot.Stop, "faltando"):
            self.run_check(broad=False)
        self.run_check(broad=False, extra=[(t, "SELECT", "NO") for t in pilot.REQUIRED])
        self.assertIn("SELECT geral em orbymon: não", self.log.getvalue())
        self.assertNotIn("revogação", self.log.getvalue())

    def test_wrong_account_or_role(self):
        with self.assertRaisesRegex(pilot.Stop, "papéis"):
            self.run_check(roles=[(1,)])
        self.admin.fetchall.return_value = [self.identity + ("root@localhost",)]
        with self.assertRaisesRegex(pilot.Stop, "instância"):
            self.run_check()

    def test_missing_totp_update(self):
        self.writes.remove(("orby_admin_users", "UPDATE", "NO"))
        with self.assertRaisesRegex(pilot.Stop, "orby_admin_users"):
            self.run_check()

    def test_reject_extra_admin_audit_writes(self):
        with self.assertRaisesRegex(pilot.Stop, "orby_admin_audit"):
            self.run_check(extra=[("orby_admin_audit", "DELETE", "NO")])

    def test_credentials_require_local_installer_profile(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(pilot.os, "fstat") as info:
            info.return_value.st_uid = 0
            info.return_value.st_mode = stat.S_IFREG | 0o640
            path = Path(folder) / "admin.env"
            values = dict(HOST=pilot.HOST, NAME="orbymon", USER=pilot.USER, PASSWORD="a"*48)
            text = "".join(f"ORBYMON_ADMIN_DB_{k}='{v}'\n" for k, v in values.items())
            path.write_text(text)
            self.assertEqual(pilot.credentials(path), values["PASSWORD"])
            for invalid in (text + text, text.replace(pilot.HOST, "remote"), text.replace(pilot.USER, "root")):
                path.write_text(invalid)
                with self.assertRaises(pilot.Stop):
                    pilot.credentials(path)
            path.write_text(text)
            info.return_value.st_mode = stat.S_IFREG | 0o644
            with self.assertRaises(pilot.Stop):
                pilot.credentials(path)
