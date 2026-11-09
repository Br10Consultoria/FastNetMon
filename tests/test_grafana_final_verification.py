"""Grafana must be reachable after ClickHouse restarts it in stage 13."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class GrafanaFinalVerificationTests(unittest.TestCase):
    def test_local_https_readiness_after_clickhouse(self):
        installer = (ROOT / "scripts/install.sh").read_text()
        stage13 = installer.index('step "13/14 ClickHouse"')
        stage14 = installer.index('step "14/14 Verificacao"')
        segment = installer[stage13:stage14]
        self.assertIn('run setup-clickhouse.sh', segment)
        self.assertIn('GRAFANA_READY=0', segment)
        self.assertIn('https://127.0.0.1:3000/api/health', segment)
        self.assertIn('systemctl is-active --quiet grafana-server', segment)
        self.assertIn('journalctl -u grafana-server', segment)
        self.assertIn('sleep 5', segment)
        self.assertLess(segment.index('run setup-clickhouse.sh'), segment.index('GRAFANA_READY=0'))

    def test_neutral_and_no_grafana_modes(self):
        installer = (ROOT / "scripts/install.sh").read_text()
        self.assertIn('if (( GRAFANA )); then\n  echo "=== Verificando Grafana', installer)
        self.assertIn('--sem-grafana) GRAFANA=0', installer)
        self.assertIn('HUAWEI=0 MIKROTIK=0', installer)

    def test_bash_syntax(self):
        subprocess.run(['bash', '-n', str(ROOT / 'scripts/install.sh')], check=True)


if __name__ == '__main__':
    unittest.main()
