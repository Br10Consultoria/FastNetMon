"""Esquema e provisionamento dos paineis de observacao passiva."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ObservationDeployTests(unittest.TestCase):
    def test_schema_defined_without_dropping_data(self):
        for filename, table in (
            ("scan_watch.sql", "orby_scan_findings"),
            ("scan_watch.sql", "orby_scan_windows"),
            ("udp_watch.sql", "orby_udp_findings"),
            ("udp_watch.sql", "orby_udp_windows"),
        ):
            sql = (ROOT / "sql" / filename).read_text()
            self.assertIn("CREATE TABLE IF NOT EXISTS " + table, sql)
            self.assertNotIn("DROP TABLE", sql.upper())

    def test_dashboards_install_schema_before_rendering(self):
        sh = (ROOT / "scripts/deploy-live-dashboards.sh").read_text()
        schema_tcp = sh.index('mariadb orbymon < "$BASE/sql/scan_watch.sql"')
        schema_udp = sh.index('mariadb orbymon < "$BASE/sql/udp_watch.sql"')
        builder = sh.index('"$BASE/grafana/build_port_investigation.py"')
        self.assertLess(schema_tcp, builder)
        self.assertLess(schema_udp, builder)
        self.assertIn("orby_scan_findings", sh)
        self.assertIn("orby_udp_findings", sh)

    def test_scan_notifier_prepared_by_install_and_update_without_activation(self):
        sh = (ROOT / "scripts/setup-scan-notify.sh").read_text()
        self.assertIn("CURRENT_USER()", sh)
        self.assertIn("orby_scan_notify_state", sh)
        self.assertIn("not-found)", sh)
        self.assertIn("loaded|masked)", sh)
        for cmd in ("systemctl enable", "systemctl start", "systemctl restart", "systemctl disable"):
            self.assertNotIn(cmd, sh)
        for path in ("scripts/install.sh", "scripts/update-fleet-safe.sh"):
            self.assertIn("setup-scan-notify.sh", (ROOT / path).read_text())
            self.assertIn("--prepare", (ROOT / path).read_text())

    def test_setup_installs_both_sources_without_mitigation(self):
        setup = (ROOT / "scripts/setup-port-investigation.sh").read_text()
        self.assertIn("sql/scan_watch.sql", setup)
        self.assertIn("sql/udp_watch.sql", setup)
        orchestrator = (ROOT / "scripts/setup-attack-observation.sh").read_text()
        self.assertIn("--check", orchestrator)
        self.assertIn("--install", orchestrator)
        self.assertIn("scripts/setup-scan-watch.sh", orchestrator)
        self.assertIn("scripts/setup-udp-watch.sh", orchestrator)
        self.assertNotIn("systemctl start orbymon-mitigation", orchestrator)
        self.assertNotIn("bgp-policy", orchestrator)


if __name__ == "__main__":
    unittest.main()
