"""Atualizacao multisservidor e auditoria de branches: verificacoes sem root."""
from pathlib import Path
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[1]
UPD=ROOT/"scripts"/"update-fleet-safe.sh"
AUDIT=ROOT/"scripts"/"audit-branches.sh"


class FleetUpdateTests(unittest.TestCase):
    def test_scripts_have_valid_bash_syntax(self):
        for file in (UPD,AUDIT):
            with self.subTest(file=file.name):
                p=subprocess.run(["bash","-n",str(file)],capture_output=True,text=True)
                self.assertEqual(p.returncode,0,p.stderr)

    def test_help_does_not_touch_system(self):
        p=subprocess.run(["bash",str(UPD),"--help"],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn("--apply",p.stdout)
        self.assertIn("--dashboards",p.stdout)

    def test_update_fails_closed_and_does_not_modify_services(self):
        text=UPD.read_text()
        for expected in ("MODE=check","git status --porcelain","git ls-remote origin",
                         "CGNAT_VENDOR=","a10|mikrotik|hillstone|none",
                         "git merge-base --is-ancestor","git worktree add --detach",
                         "unittest discover -s tests -q","git merge --ff-only",
                         "mariadb-dump --single-transaction",
                         "etc-orbymon.tar.gz","--dashboards",
                         "systemctl restart orbymon-admin.service"):
            self.assertIn(expected,text)
        for forbidden in ("git reset --hard","push --force","systemctl enable ",
                          "systemctl disable ","systemctl restart orbymon-a10-nat",
                          "systemctl restart orbymon-nfcapd",
                          "setup-attack-observation.sh --install",
                          "setup-mitigation.sh"):
            self.assertNotIn(forbidden,text)

    def test_audit_has_no_remote_mutations(self):
        text=AUDIT.read_text()
        self.assertIn("git rev-list --left-right --count",text)
        self.assertIn("incorporada_na_main",text)
        for command in ("git push","git branch -D","git reset","git merge ","git fetch --prune"):
            self.assertNotIn(command,text)


if __name__=="__main__":
    unittest.main()
