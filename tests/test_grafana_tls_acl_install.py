"""TLS do Grafana continua legivel apos instalacao neutra restringir /etc/orbymon."""
import subprocess
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class GrafanaTlsAclInstallTests(unittest.TestCase):
    def test_grafana_setup_uses_restricted_acl_not_world_traverse(self):
        s = (ROOT / "scripts/setup-grafana.sh").read_text()
        self.assertIn("setfacl -m u:grafana:--x /etc/orbymon", s)
        self.assertIn("chmod o-x /etc/orbymon", s)
        self.assertNotIn("chmod o+x /etc/orbymon", s)
        self.assertIn('runuser -u grafana -- test -r "$file"', s)
        self.assertLess(
            s.index("setfacl -m u:grafana:--x /etc/orbymon"),
            s.index('systemctl restart grafana-server')
        )

    def test_neutral_setup_restores_grafana_acl_after_install_d(self):
        s = (ROOT / "scripts/setup-neutral-config.sh").read_text()
        self.assertIn("if id grafana >/dev/null 2>&1; then", s)
        self.assertIn("setfacl -m u:grafana:--x /etc/orbymon", s)
        self.assertLess(
            s.index("install -d -o root -g orbymon -m 0750 /etc/orbymon"),
            s.index("setfacl -m u:grafana:--x /etc/orbymon")
        )
        self.assertIn("runuser -u grafana -- test -r /etc/orbymon/grafana-tls/grafana.crt", s)
        self.assertIn("runuser -u grafana -- test -r /etc/orbymon/grafana-tls/grafana.key", s)
        self.assertIn("run setup-bidir.sh --no-start", (ROOT / "scripts/install.sh").read_text())

    def test_bash_syntax(self):
        for path in ("scripts/setup-grafana.sh", "scripts/setup-neutral-config.sh"):
            subprocess.run(["bash", "-n", str(ROOT / path)], check=True)


if __name__ == "__main__":
    unittest.main()
