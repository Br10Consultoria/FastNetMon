from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock

from fmn_filters.storage_policy import pressure

review = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-storage-review.py"))


class StorageReview(TestCase):
    def test_guard(self):
        g = review["GIB"]
        for total, used, free in ((246,136,107), (250,197,50), (1000,850,150),
                                   (1000,849,151), (250,210,37), (250,0,0)):
            u = SimpleNamespace(total=total*g, used=used*g, free=free*g)
            self.assertEqual(review["margin"](u) <= 0, pressure(u))
        self.assertAlmostEqual(review["margin"](SimpleNamespace(
            total=246*g, used=136*g, free=107*g))/g, 57.8)

    def test_sql(self):
        db = MagicMock()
        c = db.cursor.return_value.__enter__.return_value
        c.fetchone.return_value = (0, 0)
        with redirect_stdout(StringIO()):
            self.assertTrue(review["database"](db))
        sql = [call.args[0] for call in c.execute.call_args_list]
        self.assertEqual(sql[1], "START TRANSACTION READ ONLY")
        self.assertTrue(all(q.startswith("SELECT ") for q in sql[2:]))
        edges = [q for q in sql if "SELECT bucket_utc" in q]
        self.assertEqual(len(edges), 18)
        self.assertTrue(all("FORCE INDEX (PRIMARY)" in q and q.endswith("LIMIT 1") for q in edges))
        db.rollback.assert_called_once()
