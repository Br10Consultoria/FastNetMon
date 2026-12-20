"""Mesma rotina de provisionamento na frota e nas instalacoes novas."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts"

class FleetDashboardTests(unittest.TestCase):
    def test_bash_syntax(self):
        for filename in ("install.sh", "update-fleet-safe.sh",
                         "deploy-live-dashboards.sh", "setup-dashboard-catalog.sh"):
            with self.subTest(script=filename):
                p = subprocess.run(("bash", "-n", str(SCRIPT / filename)),
                                   text=True, capture_output=True)
                self.assertEqual(p.returncode, 0, p.stderr)

    def test_installer_uses_full_deploy_after_wizard(self):
        script = (SCRIPT / "install.sh").read_text()
        self.assertIn("run deploy-live-dashboards.sh", script)
        self.assertIn('DASH_ARGS+=(--cgnat "$VENDOR_DASH")', script)
        self.assertIn('DASH_ARGS=(--admin-url "https://$PUBLIC_HOST:8443")', script)
        self.assertIn("CGNAT_VENDOR", script)
        self.assertIn("--cgnat-vendor", script)
        self.assertLess(script.index('install-assistant.py" --apply'),
                        script.index("run deploy-live-dashboards.sh"))
        self.assertIn('elif [[ -s /etc/orbymon/dashboard-catalog.env ]]', script)
        self.assertNotIn('(( GRAFANA )) && run deploy-live-dashboards.sh >/dev/null', script)

    def test_fleet_updater_uses_exact_same_deployer(self):
        script = (SCRIPT / "update-fleet-safe.sh").read_text()
        self.assertIn('bash "$BASE/scripts/deploy-live-dashboards.sh"', script)
        self.assertIn("--cgnat", script)
        self.assertIn('unknown) echo "[AVISO]', script)
        self.assertNotIn('"$BASE/grafana/build_port_investigation.py"', script)
        self.assertIn("grafana-orbymon.tar.gz", script)
        self.assertIn("git merge --ff-only", script)

    def test_full_deployer_passes_provider_and_admin_url(self):
        script = (SCRIPT / "deploy-live-dashboards.sh").read_text()
        self.assertIn('bash "$BASE/scripts/setup-dashboard-catalog.sh" "$@"', script)
        self.assertIn("orbyflow-portas-scans.json", script)
        self.assertIn("orbyflow-grupos-asn.json", script)
        self.assertIn("orbyflow-c2-botnets.json", script)
        self.assertIn("orbyflow-analise-ataques.json", script)
        self.assertIn('if [[ "$SOURCE" == huawei ]]; then', script)
        self.assertIn('DASHBOARDS+=" orbyflow-portas-scans.json"', script)

    def test_catalog_accepts_two_options_and_hides_unconfirmed_a10(self):
        script = (SCRIPT / "setup-dashboard-catalog.sh").read_text()
        self.assertIn('while [[ $# -gt 0 ]]; do', script)
        self.assertIn('--cgnat)', script)
        self.assertIn('--admin-url)', script)
        self.assertIn('if [[ "$VENDOR" == a10 ]]; then', script)
        self.assertNotIn('if [[ "$VENDOR" == a10 || "$VENDOR" == unknown ]]; then', script)
        self.assertIn('rm -f "$TMP/input/orbyflow-portas-scans.json"', script)
        self.assertIn('cp -p "$D/orbyflow-portas-scans.json" "$ARCH/$STAMP/"', script)

    def test_other_dashboard_deployers_preserve_admin_links(self):
        for filename in ("setup-port-investigation.sh","deploy-cgnat-investigation.sh"):
            with self.subTest(file=filename):
                text=(SCRIPT/filename).read_text()
                self.assertIn("dashboard-admin-url",text)
                self.assertIn('"\u0024{ADMIN_ARGS[@]}"',text)
                self.assertIn("build_port_investigation.py",text)
        deploy=(SCRIPT/"deploy-live-dashboards.sh").read_text()
        self.assertIn('"\u0024{ADMIN_ARGS[@]}"',deploy)
        self.assertIn("allowUiUpdates=false",deploy)
        self.assertNotIn("systemctl restart grafana-server",deploy)

if __name__ == "__main__":
    unittest.main()
