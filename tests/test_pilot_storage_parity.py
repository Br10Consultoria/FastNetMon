from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock
from datetime import datetime
import runpy

p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-storage-parity.py"))
compare = p["compare"]
FLOW = ["out", "cgnat_pool", "192.0.2.2", "100.64.0.1", "2001:db8::1", "udp", 0, 53, 16, 334,
        "POOL-1", 2, 100, 0, 0, 1]
PAIR = ["192.0.2.1", "198.51.100.1", "tcp", 443, 16, 334, 1, "", "", 64512, 64513,
        "A", "B", "BR", "BR", None, None, 1.25, 2.5, 1024, 64000, 1]


class StorageParity(TestCase):
    def test_fragments_and_duplicates(self):
        merged = FLOW[:-5] + [4, 201, 0, 0, 2]
        report, ok = compare("F4", [merged], [FLOW, FLOW[:-4]+[101, 0, 0, 1]])
        self.assertTrue(ok)
        self.assertIn("extras por chave CH=1", report)
        self.assertNotIn("100.64", report)
        self.assertNotIn("db8", report)
        self.assertFalse(compare("F4", [FLOW], [FLOW, FLOW])[1])
        doubled = FLOW[:-5] + [4, 200, 0, 0, 2]
        self.assertFalse(compare("F4", [doubled], [FLOW, FLOW])[1])

    def test_same_totals_different_keys_or_attributes(self):
        for pos in (0, 10, 15):
            other = PAIR.copy()
            other[pos] = "9"
            self.assertFalse(compare("F2", [PAIR], [other])[1])
        self.assertTrue(compare("F2", [PAIR], [PAIR[:-1]+["1"]])[1])

    def test_empty_partial_and_limit(self):
        for a, b in (([], []), ([FLOW], []), ([], [FLOW]), ([FLOW], [FLOW]*(p["LIMIT"]+1))):
            self.assertFalse(compare("F4", a, b)[1])

    def test_query_readonly(self):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        cur.execute.side_effect = [None, None, TimeoutError()]
        with self.assertRaises(TimeoutError):
            p["read"](db, "F2", datetime(2026, 1, 1))
        self.assertEqual(cur.execute.call_args_list[1].args[0], "START TRANSACTION READ ONLY")
        db.rollback.assert_called_once()

    def test_a10_hourly_names_only(self):
        import tempfile
        from contextlib import redirect_stdout
        from io import StringIO
        with tempfile.TemporaryDirectory() as d, redirect_stdout(StringIO()) as output:
            for name in ("nat-events-2026123010.tsv.gz", "nat-events-2026123011.tsv", "other"):
                (Path(d)/name).write_text("private")
            p["a10_usage"](Path(d))
            self.assertIn("20261230 horas=2", output.getvalue())
            self.assertNotIn("private", output.getvalue())

    def test_attribute_counts_and_rounding_do_not_hide_mismatch(self):
        a = PAIR.copy()
        b = PAIR.copy()
        b[17] = 1.2500001
        b[16] = 3.0
        b[12] = "private"
        report, ok = compare("F2", [a], [b])
        self.assertFalse(ok)
        self.assertIn("dst_latitude/arredondamento_6=1", report)
        self.assertIn("src_longitude/nulo=1", report)
        self.assertIn("dst_asn_name/valor=1", report)
        self.assertNotIn("private", report)

    def test_distinct_loss_and_variants(self):
        doubled = FLOW[:-5] + [4, 200, 0, 0, 2]
        self.assertIn("DISTINCT=1", compare("F4", [doubled], [FLOW, FLOW])[0])
        changed = FLOW.copy()
        changed[10] = "OTHER"
        self.assertIn("pool/variantes_CH=1", compare("F4", [doubled], [changed, FLOW])[0])

    def test_benchmark_in_memory(self):
        import gzip
        import tempfile
        from contextlib import redirect_stdout
        from io import StringIO
        with tempfile.TemporaryDirectory() as d, redirect_stdout(StringIO()) as output:
            path = Path(d)/"nat-events-2026123010.tsv.gz"
            data = gzip.compress(b"private"*1000)
            path.write_bytes(data)
            p["benchmark"](Path(d), datetime(2026, 12, 30, 14))
            self.assertEqual(path.read_bytes(), data)
            self.assertIn("restauração OK", output.getvalue())
            self.assertNotIn("private", output.getvalue())


class StorageMetrics(TestCase):
    def test_labels_do_not_relax_strict_comparison(self):
        other = PAIR.copy()
        other[17] = 1.2500001
        report, ok = compare("F2", [PAIR], [other])
        self.assertFalse(ok)
        self.assertIn("chaves+contadores=OK", report)
        self.assertIn("restritas ao arredondamento", report)
        other[0] = "other"
        self.assertIn("chaves+contadores=REVISAR", compare("F2", [PAIR], [other])[0])
