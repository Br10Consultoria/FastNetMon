"""Instalador neutro nao exige timers instalados com --no-start."""
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NeutralCalibrationVerificationTests(unittest.TestCase):
    def test_calibration_is_installed_but_not_started_by_default(self):
        setup = (ROOT / "scripts/setup-bidir.sh").read_text()
        installer = (ROOT / "scripts/install.sh").read_text()
        self.assertIn("orbymon-calibrate.timer", setup)
        self.assertIn('run setup-bidir.sh --no-start', installer)
        self.assertIn('systemctl enable --now orbymon-calibrate.timer', setup)
        self.assertIn('if [[ $START -eq 1 ]]; then', setup)

        verification = installer.split('step "14/14 Verificacao"', 1)[1]
        required_units = verification.split('UNITS="', 1)[1].split('"', 1)[0]
        self.assertNotIn("orbymon-calibrate.timer", required_units)

    def test_scripts_are_valid_bash(self):
        for script in ("scripts/install.sh", "scripts/setup-bidir.sh"):
            subprocess.run(["bash", "-n", str(ROOT / script)], check=True)


if __name__ == "__main__":
    unittest.main()
