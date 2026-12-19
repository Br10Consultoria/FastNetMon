"""Export CGNAT readiness without secrets or subscriber data."""
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "export-cgnat-c2-readiness.py"
MODULE = runpy.run_path(str(SCRIPT))


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.profile = root / "profile.json"
        self.config = root / "bidir.json"
        self.profile.write_text(json.dumps({
            "inside_private_cidrs": ["100.64.64.0/19"],
            "cgnat_pools": ["198.51.100.0/26", "203.0.113.0/26"],
            "secret": "DO-NOT-EXPORT-PROFILE-SECRET",
        }))
        self.config.write_text(json.dumps({
            "source": "huawei", "cgnat_profile_path": str(self.profile),
            "nat_socket": "/run/orbymon/nat.sock",
            "observation_ifindexes": {"in": [151], "out": [152]},
            "secret": "DO-NOT-EXPORT-CONFIG-SECRET",
        }))

    def summary(self, include=False):
        with patch.dict(MODULE["summarize"].__globals__, {
            "service_state": lambda unit: "inactive",
            "path_status": lambda path, kind="directory": "missing",
        }):
            return MODULE["summarize"](self.config, "a10", include_prefixes=include)

    def test_default_export_redacts_prefixes_secrets_and_sessions(self):
        report = self.summary()
        text = json.dumps(report)
        self.assertEqual(report["vendor_operator_declared"], "a10")
        self.assertTrue(report["not_production_config"])
        self.assertEqual(report["private_prefix_count"], 1)
        self.assertEqual(report["public_pool_count"], 2)
        self.assertNotIn("100.64.64.0/19", text)
        self.assertNotIn("198.51.100.0/26", text)
        self.assertNotIn("SECRET", text)
        self.assertNotIn("nat_socket", text.replace("nat_socket_status", ""))
        self.assertEqual(report["nat_socket_status"], "missing")

    def test_explicit_prefix_export_is_labelled_private(self):
        report = self.summary(include=True)
        self.assertIn("100.64.64.0/19", report["private_prefixes"])
        self.assertEqual(report["public_pools"], ["198.51.100.0/26", "203.0.113.0/26"])
        self.assertIn("do not commit", report["notice"].lower())
        self.assertNotIn("SECRET", json.dumps(report))

    def test_missing_config_does_not_throw_or_guess_vendor(self):
        report = MODULE["summarize"](self.config.with_name("missing.json"), "unknown")
        self.assertFalse(report["config_readable_json"])
        self.assertFalse(report["profile_readable_json"])
        self.assertEqual(report["vendor_operator_declared"], "unknown")
        self.assertEqual(report["nat_socket_status"], "not_configured")

    def test_cli_is_json_and_exposes_only_readiness(self):
        proc = subprocess.run([sys.executable, str(SCRIPT), "--config", str(self.config),
                               "--vendor", "a10"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["flow_source"], "huawei")
        self.assertNotIn("100.64.64.0/19", proc.stdout)
        self.assertNotIn("SECRET", proc.stdout)


if __name__ == "__main__":
    unittest.main()
