from datetime import datetime
import unittest

from fmn_filters.transit_customers import parse_customers, validate_customers, report_query


class TransitCustomersTests(unittest.TestCase):
    def test_same_asn_separate_prefixes(self):
        c = parse_customers("A | AS61793 | 201.130.28.0/23 2804:1968::/33")
        validate_customers(c, ["201.130.30.0/23", "2804:1968:8000::/33"])
        with self.assertRaises(ValueError):
            validate_customers(c, ["201.130.28.0/22"])
        with self.assertRaises(ValueError):
            parse_customers("A | 61793 | 2804:1968::/32 2804:1968::/33")
        with self.assertRaises(ValueError):
            parse_customers("A | 61793 | 100.64.0.0/10")

    def test_query_both_faces(self):
        groups = [{"cidrs": ["201.130.30.0/23", "2804:1968:8000::/33"]},
                  {"cidrs": ["201.130.28.0/23"]}]
        cfg = {"source": "huawei", "observation_ifindexes": {"in": [175], "out": [207]}}
        sql, params = report_query(groups, cfg, datetime(2026, 12, 3, 12))
        self.assertIn("input_if IN (%s)", sql)
        self.assertIn("output_if IN (%s)", sql)
        self.assertEqual(sql.count("%s"), len(params))
        self.assertIn("netflow_direction=%s", sql)
        self.assertIn("HAVING gid>=0", sql)
        self.assertEqual(params[9], datetime(2026, 12, 3, 11, 55))
        self.assertEqual(params[11:13], (0, 175))
        self.assertEqual(params[-2:], (1, 207))
        cfg["observation_ifindexes"]["out"] = []
        with self.assertRaises(ValueError):
            report_query(groups, cfg, datetime(2026, 12, 3, 12))
