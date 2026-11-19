"""Reset do historico: nomes fixos, seguranca e modo simulacao."""
from pathlib import Path
import ast
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/reset-history.py"


class ResetHistoryTests(unittest.TestCase):
    def test_syntax(self):
        ast.parse(SCRIPT.read_text(encoding="utf-8"))

    def test_simulation_has_no_destructive_actions(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=ROOT, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("SIMULACAO", result.stdout)
        self.assertIn("--execute", result.stdout)

    def test_root_check_uses_os_geteuid_not_sys(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("os.geteuid() != 0", source)
        self.assertNotIn('hasattr(sys, "getuid")', source)
        self.assertIn("VALIDACAO: usuario root OK", source)

    def test_configuration_tables_explicitly_excluded(self):
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        assigned = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ("HISTORY_TABLES", "CH_TABLES"):
                        assigned[target.id] = set(ast.literal_eval(node.value))
        tables = assigned["HISTORY_TABLES"]
        for t in ("orby_admin_users", "orby_filter_rules", "orby_saved_filters",
                  "orby_net_prefixes", "orby_customers", "orby_interface_names",
                  "orby_exceptions", "orby_mitigations", "orby_mitigation_status",
                  "orby_asn_groups", "orby_asn_group_members"):
            self.assertNotIn(t, tables)
        for t in ("orby_traffic_minute", "orby_flow_minute",
                  "orby_ip_pairs_minute", "orby_ingested_files",
                  "orby_flow_ingested_files", "orby_ip_ingested_files"):
            self.assertIn(t, tables)
        self.assertEqual(assigned["CH_TABLES"],
                         {"flow_minute", "orby_ip_pairs_minute", "orby_sync_state"})


if __name__ == "__main__":
    unittest.main()
