"""Installador deve funcionar sem Huawei, MikroTik ou A10 configurados."""
import json
from pathlib import Path
import subprocess
import unittest

from fmn_filters.bidir_config import validate_config as validate_bidir, build_scopes
from fmn_filters.cgnat_baseline import validate_config as validate_profile

ROOT = Path(__file__).resolve().parents[1]


class VendorNeutralInstallTests(unittest.TestCase):
    def test_empty_network_profile_is_valid_but_not_fake_traffic(self):
        cfg = json.loads((ROOT / "rules/cgnat-profiles.empty.json").read_text())
        self.assertEqual(validate_profile(cfg)["protected_cidrs"], [])
        bad = {**cfg, "cgnat_pools": ["45.238.170.64/26"]}
        with self.assertRaisesRegex(ValueError, "protected_cidrs"):
            validate_profile(bad)

    def test_detector_can_be_unconfigured_only_while_disabled(self):
        cfg = json.loads((ROOT / "rules/bidir.example.json").read_text())
        cfg.update(enabled=False, source="none", asns=[], a10_sources=[])
        profile = validate_profile(json.loads(
            (ROOT / "rules/cgnat-profiles.empty.json").read_text()))
        self.assertEqual(validate_bidir(cfg)["source"], "none")
        build_scopes(cfg, profile)
        cfg["enabled"] = True
        with self.assertRaises(ValueError):
            validate_bidir(cfg)
        cfg["source"] = "mikrotik"
        with self.assertRaisesRegex(ValueError, "blocos protegidos"):
            build_scopes(cfg, profile)

    def test_default_install_does_not_start_any_vendor(self):
        script = (ROOT / "scripts/install.sh").read_text()
        self.assertIn("HUAWEI=0 MIKROTIK=0", script)
        self.assertIn("--huawei) HUAWEI=1", script)
        self.assertIn("run setup-ip-analytics.sh --no-start", script)
        self.assertIn("run setup-bidir.sh --no-start", script)
        self.assertIn("run setup-neutral-config.sh", script)
        self.assertIn('(( HUAWEI )) && UNITS=', script)
        self.assertIn('(( MIKROTIK )) && UNITS=', script)
        self.assertNotIn('UNITS="mariadb orbymon-nfcapd@huawei', script)

    def test_private_bootstrap_does_not_leak_private_key(self):
        script = (ROOT / "scripts/bootstrap-private.sh").read_text()
        self.assertIn("ssh-keygen -q -t ed25519", script)
        self.assertIn('cat "$KEY.pub"', script)
        self.assertNotIn('cat "$KEY"', script)
        self.assertIn("ls-remote", script)
        self.assertIn("StrictHostKeyChecking yes", script)
        self.assertIn("exec bash \"$BASE/scripts/install.sh\" \"$@\"", script)

    def test_scripts_syntactically_valid(self):
        for script in ("install.sh", "setup-neutral-config.sh", "setup-ip-analytics.sh",
                       "setup-performance.sh", "setup-cgnat-ports.sh", "bootstrap-private.sh"):
            subprocess.run(["bash", "-n", str(ROOT / "scripts" / script)], check=True)


if __name__ == "__main__":
    unittest.main()
