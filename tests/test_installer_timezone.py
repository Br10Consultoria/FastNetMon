"""Fuso inicial America/Bahia com preservacao das escolhas do administrador."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class InstallerTimezoneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (ROOT / "scripts/install.sh").read_text()

    def test_default_and_explicit_override(self):
        s = self.script
        self.assertIn('TIMEZONE="America/Bahia" TIMEZONE_EXPLICIT=0', s)
        self.assertIn('--timezone) [[ $# -ge 2 ]]', s)
        self.assertIn('TIMEZONE="$2"; TIMEZONE_EXPLICIT=1;', s)
        self.assertIn('-f "/usr/share/zoneinfo/$TIMEZONE"', s)

    def test_setup_once_and_preserve_manual_changes(self):
        s = self.script
        self.assertIn('TZ_MARKER=/etc/orbymon/.timezone-initialized', s)
        self.assertIn('if [[ ! -f "$TZ_MARKER" ]] || (( TIMEZONE_EXPLICIT )); then', s)
        self.assertIn('timedatectl set-timezone "$TIMEZONE"', s)
        self.assertIn('chmod 0600 "$TZ_MARKER"', s)
        self.assertIn('Fuso local preservado:', s)
        self.assertIn('-s /etc/orbymon/pipeline.env && $TIMEZONE_EXPLICIT -eq 0', s)
        self.assertIn('Fuso existente preservado na atualizacao:', s)
        self.assertLess(
            s.index('Fuso existente preservado na atualizacao:'),
            s.index('Fuso configurado: $TIMEZONE'))
        self.assertLess(s.index('run bootstrap-pilot.sh'), s.index('TZ_MARKER='))
        self.assertLess(s.index('TZ_MARKER='), s.index('if (( HUAWEI )); then'))

    def test_ntp_checked_without_forcing_clock_adjustment(self):
        s = self.script
        self.assertIn('timedatectl show -p NTPSynchronized --value', s)
        self.assertNotIn('timedatectl set-time ', s)
        self.assertNotIn('timedatectl set-ntp ', s)

    def test_valid_bash(self):
        subprocess.run(["bash", "-n", str(ROOT / "scripts/install.sh")], check=True)


if __name__ == "__main__":
    unittest.main()
