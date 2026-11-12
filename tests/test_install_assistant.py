"""Contratos do wizard de instalacao sem alterar o servidor."""
from __future__ import annotations

import importlib.util
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "install-assistant.py"
spec = importlib.util.spec_from_file_location("orby_install_assistant", SCRIPT)
wizard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wizard)


class InstallAssistantTests(unittest.TestCase):
    def test_public_prefixes(self):
        self.assertEqual(wizard.cidrs("45.160.170.0/23, 8.8.8.0/24", public=True),
                         ["45.160.170.0/23", "8.8.8.0/24"])
        with self.assertRaises(ValueError):
            wizard.cidrs("203.0.113.0/24", public=True)
        with self.assertRaises(ValueError):
            wizard.cidrs("100.64.64.0/19", public=True)
        with self.assertRaises(ValueError):
            wizard.cidrs("45.160.170.1/23", public=True)
        with self.assertRaises(ValueError):
            wizard.cidrs("45.160.170.0/23 45.160.170.0/23", public=True)

    def test_private_cgnat_scope(self):
        self.assertEqual(wizard.cidrs("100.64.64.0/19", shared=True),
                         ["100.64.64.0/19"])
        with self.assertRaises(ValueError):
            wizard.cidrs("10.0.0.0/8", shared=True)

    def test_asns_and_interfaces(self):
        self.assertEqual(wizard.asns("262687, 64512"), [64512, 262687])
        self.assertEqual(wizard.indexes("369 334 369"), [334, 369])
        with self.assertRaises(ValueError):
            wizard.asns("0")
        with self.assertRaises(ValueError):
            wizard.indexes("-1")
        with self.assertRaises(ValueError):
            wizard.indexes("4294967296")

    def test_install_flow_sources_and_timer_units(self):
        install = (ROOT / "scripts" / "install.sh").read_text()
        setup = (ROOT / "scripts" / "setup-ip-analytics.sh").read_text()
        self.assertIn("--wizard) WIZARD_FORCE=1", install)
        self.assertIn("install-assistant.py", install)
        self.assertIn("setup-ip-analytics.sh --source huawei", install)
        self.assertIn("setup-ip-analytics.sh --source mikrotik", install)
        self.assertIn("SOURCE=", setup)
        for suffix in ("service", "timer"):
            path = ROOT / "deploy" / "systemd" / ("orbymon-ip-mikrotik." + suffix)
            self.assertTrue(path.exists(), str(path))


if __name__ == "__main__":
    unittest.main()
