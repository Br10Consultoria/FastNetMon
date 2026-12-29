"""Migração isolada do Grafana. Sem acesso à rede ou ao MariaDB do servidor."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("grafana_pilot", ROOT / "scripts/pilot-grafana-access.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class GrafanaPilot(unittest.TestCase):
    def setUp(self):
        self.present = pilot.REQUIRED | {"orby_threat_netmap_view", "orby_local"}
        self.allowed = self.present & pilot.policy["GRAFANA"]
        self.direct = {"orby_threat_netmap_view": {"SELECT"}}
        self.original = self.present, True, self.direct
        self.ready = self.present, True, {t: {"SELECT"} for t in self.allowed}
        self.final = self.present, False, self.ready[2]
        self.cur = MagicMock()
        self.cur.fetchall.side_effect = [[(1,)], [("lab", 3306, 1, "/db/", "root@localhost")]]
        self.backup = MagicMock()
        self.probe = MagicMock()
        self.state = MagicMock(return_value=self.original)
        overrides = patch.multiple(pilot, state=self.state, backup=self.backup,
                                   check_boards=MagicMock(), probe=self.probe)
        self.addCleanup(overrides.stop)
        overrides.start()
        for ctx in [redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())]:
            ctx.__enter__()
            self.addCleanup(ctx.__exit__, None, None, None)

    def changes(self):
        return [c.args[0] for c in self.cur.execute.call_args_list if not c.args[0].startswith("SELECT")]

    def test_read_only_and_idempotent(self):
        pilot.migrate(self.cur, None, False)
        self.assertEqual(self.changes(), [])
        self.backup.assert_not_called()
        self.assertFalse(self.probe.call_args.args[-1])
        self.cur.fetchall.side_effect = [[(1,)], [("lab", 3306, 1, "/db/", "root@localhost")]]
        self.state.return_value = self.final
        pilot.migrate(self.cur, None, True)
        self.assertTrue(self.probe.call_args.args[-1])
        self.backup.assert_not_called()
        self.assertEqual(self.changes(), [])

    def test_only_new_dashboard_grants_and_last_revoke(self):
        self.state.side_effect = [self.original, self.original, self.ready, self.final]
        pilot.migrate(self.cur, None, True)
        self.backup.assert_called_once()
        self.assertEqual(self.changes(), [
            f"GRANT SELECT ON orbymon.orby_attack_events TO {pilot.ACCOUNT}",
            f"GRANT SELECT ON orbymon.orby_filter_rules TO {pilot.ACCOUNT}",
            f"GRANT SELECT ON orbymon.orby_ip_pairs_minute TO {pilot.ACCOUNT}",
            f"REVOKE SELECT ON orbymon.* FROM {pilot.ACCOUNT}"])
        self.assertTrue(self.probe.call_args.args[-1])

    def test_failed_probe_restores_only_grants_changed_by_this_run(self):
        self.state.side_effect = [self.original, self.original, self.ready, self.final, self.final, self.original]
        self.probe.side_effect = [None, pilot.Stop("falha")]
        with self.assertRaisesRegex(pilot.Stop, "falha"):
            pilot.migrate(self.cur, None, True)
        sql = self.changes()
        self.assertEqual(sql[4], f"GRANT SELECT ON orbymon.* TO {pilot.ACCOUNT}")
        self.assertEqual(len(sql[5:]), 3)
        self.assertTrue(all(q.startswith("REVOKE SELECT ON orbymon.orby_") for q in sql[5:]))
        self.assertNotIn("threat_netmap", str(sql))

    def test_backup_error_blocks_all_mutations(self):
        self.backup.side_effect = OSError()
        with self.assertRaises(OSError):
            pilot.migrate(self.cur, None, True)
        self.assertFalse(self.changes())

    def test_wrong_instance_or_wrong_account(self):
        # Exercitar a função real abaixo, sem reaproveitar o mock de setUp.
        connect = MagicMock()
        reader = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
        reader.fetchall.return_value = [("lab", 3306, 1, "/db/", "root@localhost")]
        with self.assertRaises(pilot.Stop):
            self.real_probe(connect, ("lab", 3306, 1, "/db/"), self.allowed, False)
        reader.fetchall.return_value = [("lab", 3307, 1, "/db/", "orbymon_grafana@127.0.0.1")]
        with self.assertRaises(pilot.Stop):
            self.real_probe(connect, ("lab", 3306, 1, "/db/"), self.allowed, False)

    def test_local_table_outside_catalog_blocks_migration(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(pilot, "BOARDS", Path(folder)):
            path = Path(folder) / "local.json"
            path.write_text('{"rawSql":"SELECT * FROM orbymon.orby_local", "title":"sigiloso"}')
            log = io.StringIO()
            with redirect_stdout(log), self.assertRaises(pilot.Stop):
                self.real_boards(self.present, self.allowed)
            self.assertIn("local.json | Fora do plano de leitura: orby_local", log.getvalue())
            self.assertNotIn("SELECT", log.getvalue())
            self.assertNotIn("sigiloso", log.getvalue())
            path.write_text('{"rawSql":"SELECT * FROM orby_attack_events"}')
            self.real_boards(self.present, self.allowed)

    def test_generated_huawei_board_uses_mariadb_for_scans_with_either_backend(self):
        with patch.object(sys, "path", [str(ROOT / "grafana"), *sys.path]):
            from build_port_investigation import build
        cfg = {"source": "huawei", "observation_ifindexes": {"in": [175], "out": [175]},
               "transit_customers": [{"name": "Lab", "asn": 268341, "cidrs": ["45.238.170.0/23"]}]}
        scans = {"orby_scan_findings", "orby_scan_windows", "orby_udp_findings", "orby_udp_windows"}
        present = self.present | scans | pilot.policy["SOC"] | pilot.policy["GRAFANA"]
        allowed = present & pilot.policy["GRAFANA"]
        with tempfile.TemporaryDirectory() as folder, patch.object(pilot, "BOARDS", Path(folder)):
            path = Path(folder) / "orbyflow-portas-scans.json"
            for ch in (False, True):
                with self.subTest(clickhouse=ch):
                    board = build(ch, cfg, {"protected_cidrs": []})
                    path.write_text(json.dumps(board))
                    with self.assertRaisesRegex(pilot.Stop, "4 objetos"):
                        self.real_boards(present, allowed - scans)
                    log = io.StringIO()
                    with redirect_stdout(log):
                        self.real_boards(present, allowed)
                    self.assertIn(path.name, log.getvalue())
                    for name in scans:
                        self.assertIn(name, log.getvalue())
                    with self.assertRaisesRegex(pilot.Stop, "ausentes"):
                        self.real_boards(present - {"orby_udp_windows"}, allowed)

    def test_only_read_grants_for_scan_dashboard_and_no_other_soc_tables(self):
        scans = {"orby_scan_findings", "orby_scan_windows", "orby_udp_findings", "orby_udp_windows"}
        present = pilot.policy["SOC"] | pilot.SENSITIVE | {"orby_scan_notify_state", "orby_local"}
        for prepare in (False, True):
            changes = list(pilot.policy["plan"]("grafana", pilot.USER, present, {"SELECT"}, {}, prepare))
            if not prepare:
                self.assertEqual(changes.pop()[0], f"REVOKE SELECT ON orbymon.* FROM {pilot.ACCOUNT}")
            self.assertEqual(changes, [
                (f"GRANT SELECT ON orbymon.{name} TO {pilot.ACCOUNT}",
                 f"REVOKE SELECT ON orbymon.{name} FROM {pilot.ACCOUNT}") for name in sorted(scans)])

    def test_empty_or_unrecognized_dashboards_block_migration(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(pilot, "BOARDS", Path(folder)):
            with self.assertRaises(pilot.Stop):
                self.real_boards(self.present, self.allowed)
            path = Path(folder) / "local.json"
            path.write_text('{"rawSql":"SELECT 1"}')
            with self.assertRaises(pilot.Stop):
                self.real_boards(self.present, self.allowed)

    real_probe = staticmethod(pilot.probe)
    real_boards = staticmethod(pilot.check_boards)
