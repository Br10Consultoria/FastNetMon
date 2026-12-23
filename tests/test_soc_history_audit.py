"""Auditoria read-only de lacunas historicas 6h/24h."""
import unittest
from datetime import datetime, timedelta
from unittest import mock

from fmn_filters import soc_history_audit as gap

END = datetime(2026, 12, 23, 11)


class Cur:
    def __init__(self):
        self.queries = []
        self.rows = []
        self.last = END
        self.windows = [
            (END - timedelta(hours=i), 6, "complete", 6, "")
            for i in (0, 2)
        ]
        self.snapshots = [
            (END - timedelta(hours=i), "same", 10, 1)
            for i in range(27)
        ]

    def execute(self, sql, args=()):
        self.queries.append((sql, args))
        if "MAX(bucket_end)" in sql:
            self.rows = [(self.last,)]
        elif "orby_behavior_long_windows" in sql:
            self.rows = self.windows
        elif "orby_behavior_snapshots" in sql:
            self.rows = self.snapshots
        else:
            raise AssertionError("SQL inesperado: " + sql)

    def fetchall(self):
        return list(self.rows)


class GapTests(unittest.TestCase):
    def test_lacuna_mas_snapshots_disponiveis(self):
        cur = Cur()
        with mock.patch.object(gap.history, "load",
                               return_value=("complete", 6, [[]], (5,12), "")) as load:
            r = gap.audit(cur, END, 3)
        self.assertEqual(r["expected_6h"], 3)
        self.assertEqual(r["complete_6h"], 2)
        self.assertEqual(r["missing_6h"], 1)
        self.assertEqual(r["possible_repair_6h"], 1)
        self.assertEqual(load.call_count, 1)
        row = next(d for d in r["problems"] if
                   d["bucket_end"] == END-timedelta(hours=1))
        self.assertEqual(row["repair_6h"], "dry_run_possible")
        self.assertEqual(r["backfill_performed"], 0)
        for sql, _ in cur.queries:
            self.assertTrue(sql.startswith("SET STATEMENT max_statement_time=3 FOR SELECT"),sql)
            self.assertFalse(any(w in sql for w in ("INSERT", "UPDATE", "DELETE")))

    def test_snapshots_expirados_impedem_reparo(self):
        cur = Cur()
        cur.snapshots = cur.snapshots[:1]
        with mock.patch.object(gap.history, "load") as load:
            r = gap.audit(cur, END, 3)
        self.assertEqual(r["possible_repair_6h"], 0)
        row = next(d for d in r["problems"] if
                   d["bucket_end"] == END-timedelta(hours=1))
        self.assertEqual(row["repair_6h"], "snapshots_missing_or_expired")
        load.assert_not_called()

    def test_politica_mudou_impede_reparo(self):
        cur = Cur()
        at, _, n, chunks = cur.snapshots[3]
        cur.snapshots[3] = (at, "changed", n, chunks)
        with mock.patch.object(gap.history, "load") as load:
            r = gap.audit(cur, END, 3)
        self.assertEqual(r["possible_repair_6h"], 0)
        row = next(d for d in r["problems"] if
                   d["bucket_end"] == END-timedelta(hours=1))
        self.assertEqual(row["repair_6h"], "policy_changed")
        load.assert_not_called()

    def test_limitacao_sem_criar_falso_verde(self):
        cur = Cur()
        cur.windows = []
        with mock.patch.object(gap.history, "load",
                               return_value=("complete", 6, [[]], (5,12), "")) as load:
            r = gap.audit(cur, END, 12)
        self.assertEqual(load.call_count, gap.MAX_RECHECK)
        self.assertTrue(r["recheck_limited"])
        self.assertEqual(r["missing_6h"], 12)
        self.assertEqual(r["complete_6h"], 0)

    def test_horas_e_end_utc_validados(self):
        cur = Cur()
        for h in (0, 49, True, 1.5):
            with self.assertRaises(ValueError):
                gap.audit(cur, END, h)
        with self.assertRaises(ValueError):
            gap.audit(cur, END + timedelta(minutes=1), 3)

    def test_24h_warming_nao_oculta_estado_de_6h(self):
        cur = Cur()
        cur.windows.append((END-timedelta(hours=1), 24, "warming", 13, "startup"))
        with mock.patch.object(gap.history, "load",
                               return_value=("complete", 6, [[]], (5,12), "")):
            r = gap.audit(cur, END, 3)
        row = next(d for d in r["problems"] if
                   d["bucket_end"] == END-timedelta(hours=1))
        self.assertEqual(row["state_24h"], "warming")
        self.assertEqual(row["repair_6h"], "dry_run_possible")


if __name__ == "__main__":
    unittest.main()
