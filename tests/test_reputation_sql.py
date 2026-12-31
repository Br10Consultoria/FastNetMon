import io
import runpy
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock

from fmn_filters import reputation as rep


class ReputationSQL(TestCase):
    def setUp(self):
        self.scopes = Mock()
        self.scopes.classify.return_value = ("cgnat_pool", "pool", 0)
        self.db = Mock()
        self.cur = self.db.cursor.return_value
        self.cur.fetchall.return_value = []
        self.items = [rep.Listing("192.0.2.9", name, name, "mail", "", ports)
                      for name, ports in (("a", rep.MAIL), ("b", rep.MAIL), ("c", (22,)))]

    def store(self):
        rep.store(self.db, self.items, [], {}, self.scopes, "test", rep.utcnow())

    def test_cache_limited_to_run_preserves_inserts_and_ports(self):
        self.store()
        self.store()
        sql = [call.args[0] for call in self.cur.execute.call_args_list]
        self.assertEqual(sum("orby_flow_minute" in s for s in sql), 4)
        self.assertEqual(sum("orby_attack_events" in s for s in sql), 4)
        self.assertEqual(sum("INSERT INTO orby_reputation_listings" in s for s in sql), 6)
        self.assertEqual(self.db.commit.call_count, 2)

    def test_no_retry_or_commit_on_timeout(self):
        self.cur.execute.side_effect = TimeoutError("192.0.2.9")
        with redirect_stderr(io.StringIO()) as log, self.assertRaises(TimeoutError):
            self.store()
        self.assertIn("etapa=fluxos", log.getvalue())
        self.assertNotIn("192.0.2.9", log.getvalue())
        self.cur.execute.assert_called_once()
        self.db.commit.assert_not_called()

    def test_plan_only(self):
        inspect = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                     "scripts/pilot-reputation-plan.py"))["inspect_plans"]
        self.cur.fetchone.return_value = (1, None, 1)
        self.cur.description = [("type",), ("key",), ("rows",)]
        self.cur.fetchall.side_effect = [[("192.0.2.9", "dedicated", 1)] * 2] + [
            [("range", "ix", 123)]] * 3
        with redirect_stdout(io.StringIO()) as log:
            self.assertEqual(inspect(self.db, "test", rep), 0)
        sql = [call.args[0] for call in self.cur.execute.call_args_list]
        self.assertIn("START TRANSACTION READ ONLY", sql)
        self.assertEqual(len(sql), 7)
        self.assertTrue(all(q.startswith("EXPLAIN SELECT") for q in sql[-3:]))
        self.assertNotIn("192.0.2.9", log.getvalue())
