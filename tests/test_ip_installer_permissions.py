"""Regression checks for the table-scoped IP analytics retention grant."""
from pathlib import Path
import unittest

PROJECT = Path(__file__).resolve().parents[1]


class IpInstallerPermissionsTests(unittest.TestCase):
    def test_prune_grants_are_scoped_and_precede_service_start(self):
        script = (PROJECT / "scripts/setup-ip-analytics.sh").read_text(encoding="utf-8")
        start = script.index('systemctl start "$UNIT.service"')
        self.assertIn('UNIT="orbymon-ip-$SOURCE"', script)
        for table in ("orby_ip_pairs_minute", "orby_ip_ingested_files"):
            sql = f"GRANT DELETE ON orbymon.{table}"
            self.assertIn(sql, script)
            self.assertLess(script.index(sql), start)
        self.assertNotIn("GRANT DELETE ON orbymon.*", script)


if __name__ == "__main__":
    unittest.main()
