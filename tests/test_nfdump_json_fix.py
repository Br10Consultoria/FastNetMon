"""Regressao: nfdump 1.7.3/1.7.4 gera JSON com in_bytes=in_packets."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NfdumpJsonFixTests(unittest.TestCase):
    def test_installer_detects_and_fixes_prior_to_ingestion(self):
        code = (ROOT / "scripts/install.sh").read_text()
        self.assertIn("run setup-nfdump-fixed.sh", code)
        self.assertLess(code.index("run setup-nfdump-fixed.sh"),
                        code.index("run setup-ip-analytics.sh"))

    def test_fixed_reader_is_pinned_and_collector_unmodified(self):
        code = (ROOT / "scripts/setup-nfdump-fixed.sh").read_text()
        self.assertIn("1\\.7\\.(3|4)", code)
        self.assertIn("79d251c89b4075ebea1e6939883e6fe489b7611a", code)
        self.assertIn("staging/usr/local/bin/nfdump", code)
        self.assertIn("/usr/local/bin/nfdump", code)
        self.assertNotIn("systemctl stop", code)
        self.assertNotIn("systemctl restart", code)
        self.assertNotIn("install -o root -g root -m 0755 \"$compiled\" /usr/bin/nfcapd", code)

    def test_readers_use_corrected_path_first(self):
        for unit in ("orbymon-ip-huawei.service", "orbymon-ip-mikrotik.service",
                     "orbymon-flow-rollup-huawei.service"):
            code = (ROOT / "deploy/systemd" / unit).read_text()
            self.assertIn("Environment=PATH=/usr/local/bin:/usr/bin:/bin", code)


if __name__ == "__main__":
    unittest.main()
