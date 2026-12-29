import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grafana"))
from build_port_investigation import build, traffic_filters


class PilotTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("pilot_ui", ROOT / "scripts/pilot-ui.py")
        p = self.p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(p)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        p.BOARDS = base
        p.STATE = base / "backup"
        p.DROP = base / "admin.d" / "pilot.conf"
        p.ctl = Mock(side_effect=lambda *args: str(p.DROP) if "DropInPaths" in args else "123")
        p.healthy = Mock()
        p.observer = Mock(return_value="token")
        self.path = base / (p.NAMES[0] + ".json")
        self.path.write_bytes(b"old")
        self.changes = {self.path: (b"old", b"new", p.regular(self.path)[1])}

    def test_no_changes_to_scope_or_detectors(self):
        cfg = dict(source="huawei", observation_ifindexes={"in":[10],"out":[20]})
        for ch in (True, False):
            board = build(ch, cfg, {"protected_cidrs":["192.0.2.0/24"]})
            variables, sql = traffic_filters(ch)
            del board["templating"]["list"][-len(variables):]
            board["links"] = [{"url": "/custom"}]
            for panel in board["panels"][:6]:
                target, = panel["targets"]
                target["rawSql"] = target["rawSql"].replace(sql, "")
            migrated = self.p.migrate(board["uid"], board)
            self.assertEqual(migrated["links"], board["links"])
            self.assertEqual(migrated["panels"], build(ch, cfg, {"protected_cidrs":["192.0.2.0/24"]})["panels"])
            with self.assertRaises(self.p.Stop):
                self.p.migrate(board["uid"], migrated)

    def publish(self):
        with patch.object(Path, "samefile", return_value=True):
            self.p.apply(self.changes, "token")

    def test_failure_after_dashboard_write(self):
        p = self.p
        p.observer.side_effect = ["token", "changed"]
        with self.assertRaisesRegex(p.Stop, "observador"):
            self.publish()
        self.assertEqual(self.path.read_bytes(), b"old")
        self.assertFalse(p.DROP.exists())
        restarts = [c.args for c in p.ctl.call_args_list if c.args[0] == "restart"]
        self.assertEqual(restarts, [("restart", p.ADMIN)] * 2)

    def test_rollback(self):
        self.publish()
        self.assertEqual(self.path.read_bytes(), b"new")
        self.p.rollback()
        self.assertEqual(self.path.read_bytes(), b"old")
        self.assertFalse(self.p.DROP.exists())

    def test_later_edit_preserved(self):
        self.publish()
        self.path.write_bytes(b"local")
        with self.assertRaisesRegex(self.p.Stop, "manualmente"):
            self.p.rollback()
        self.assertEqual(self.path.read_bytes(), b"local")
        self.assertFalse(self.p.DROP.exists())
