"""Prevent ClickHouse apt NO_PUBKEY regressions in fresh/resumed installs."""
import subprocess
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ClickhouseAptTests(unittest.TestCase):
    def test_repair_verifies_official_fingerprint_and_signed_by(self):
        s = (ROOT / "scripts/repair-clickhouse-apt.sh").read_text()
        self.assertIn("3A9EA1193A97B548BE1457D48919F6BD2B48D754", s)
        self.assertIn("https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key", s)
        self.assertIn("gpg --batch --show-keys --with-colons", s)
        self.assertIn("grep -Fxq", s)
        self.assertIn("chmod 0644", s)
        self.assertIn("signed-by=%s", s)
        self.assertNotIn("trusted=yes", s)
        self.assertNotIn("allow-unauthenticated", s)

    def test_existing_source_fixed_before_first_apt_update(self):
        s = (ROOT / "scripts/install.sh").read_text()
        check = 'bash "$BASE/scripts/repair-clickhouse-apt.sh"'
        self.assertIn(check, s)
        self.assertLess(s.index(check), s.index("apt-get update -q"))
        ch = (ROOT / "scripts/setup-clickhouse.sh").read_text()
        self.assertIn(check, ch)
        self.assertLess(ch.index(check), ch.index("apt-get update -q"))

    def test_script_syntax(self):
        for name in ("install.sh", "setup-clickhouse.sh", "repair-clickhouse-apt.sh"):
            subprocess.run(["bash", "-n", str(ROOT / "scripts" / name)], check=True)


if __name__ == "__main__":
    unittest.main()
