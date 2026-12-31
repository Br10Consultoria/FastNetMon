import importlib.util
from pathlib import Path
import tempfile
from unittest import TestCase, mock

ROOT = Path(__file__).resolve().parents[1]


class Pilot(TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("pilot", ROOT / "scripts/pilot-reputation.py")
        p = self.p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(p)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        p.MODULE, p.DROP, p.LIVE = folder/"rep", folder/"unit.d/test.conf", folder/"live"
        p.LIVE.write_text("base")
        p.BASE = p.digest(p.LIVE)
        p.prop = self.prop
        p.ctl = mock.Mock()
        patch = mock.patch.object(p.subprocess, "run")
        self.run_cmd = patch.start()
        self.addCleanup(patch.stop)

    def prop(self, unit, key):
        p = self.p
        return {"FragmentPath": str(ROOT/"deploy/systemd"/p.UNIT),
                "InvocationID": "same", "NeedDaemonReload": "no",
                "ActiveState": "inactive" if unit == p.UNIT else "active",
                "NextElapseUSecRealtime": "scheduled",
                "DropInPaths": str(p.DROP) if p.DROP.exists() else "",
                "BindReadOnlyPaths": f"{p.MODULE}:{p.LIVE}:rbind" if p.DROP.exists() else ""}[key]

    def test_roundtrip(self):
        p = self.p
        p.execute("check")
        self.assertFalse(p.MODULE.exists())
        p.execute("apply")
        p.execute("verify")
        with self.assertRaises(RuntimeError):
            p.execute("apply")
        p.execute("rollback")
        self.assertFalse(p.DROP.exists())
        self.assertFalse(p.MODULE.exists())
        self.assertEqual(p.LIVE.read_text(), "base")
        self.assertEqual(p.ctl.call_args_list, [mock.call("daemon-reload")]*2)
        self.assertEqual(self.run_cmd.call_count, 1)

    def test_failed_verify_restores(self):
        p = self.p
        p.verify = mock.Mock(side_effect=RuntimeError)
        with self.assertRaises(RuntimeError):
            p.execute("apply")
        self.assertFalse(p.DROP.exists())
        self.assertFalse(p.MODULE.exists())

    def test_preserves_customization(self):
        p = self.p
        p.publish(p.DROP, b"local")
        for action in ("apply", "rollback"):
            with self.assertRaises(RuntimeError):
                p.execute(action)
        self.assertEqual(p.DROP.read_bytes(), b"local")
        p.ctl.assert_not_called()

    def legacy(self):
        p = self.p
        unit = p.LIVE.parent / p.UNIT
        unit.write_bytes((ROOT/"deploy/systemd"/p.UNIT).read_bytes().replace(
            b"Description=OrbyFlow -", b"Description=OrbyMon -"))
        self.assertEqual(p.digest(unit), p.LEGACY_SERVICE)
        p.prop = lambda name, key: str(unit) if key == "FragmentPath" else self.prop(name, key)
        return unit

    def test_legacy_description_roundtrip(self):
        p = self.p
        unit = self.legacy()
        for action in ("check", "apply", "verify", "rollback"):
            p.execute(action)
        self.assertEqual(p.digest(unit), p.LEGACY_SERVICE)

    def test_unknown_unit_stops_before_apply(self):
        p = self.p
        unit = self.legacy()
        unit.write_bytes(unit.read_bytes().replace(b"User=orbymon", b"User=root"))
        with self.assertRaisesRegex(RuntimeError, "Unidade systemd"):
            p.execute("apply")
        self.assertFalse(p.MODULE.exists())
        self.run_cmd.assert_not_called()
        p.ctl.assert_not_called()

    def test_legacy_does_not_bypass_module_check(self):
        p = self.p
        self.legacy()
        p.LIVE.write_text("custom")
        with self.assertRaisesRegex(RuntimeError, "Módulo reputation"):
            p.execute("apply")
        self.assertFalse(p.MODULE.exists())
        self.run_cmd.assert_not_called()
        p.ctl.assert_not_called()
