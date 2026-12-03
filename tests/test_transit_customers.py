from datetime import datetime
import unittest

from fmn_filters.transit_customers import (parse_customers, validate_customers, report_query,
                                           parse_own_asns, validate_own_asns, consolidated_asns)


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

    def test_consolidation_shared_asn(self):
        cfg = {"ipv6_protected_cidrs": ["2804:1968:8000::/33", "2804:71e4:4000::/34"],
               "transit_customers": parse_customers("Cliente AS61793 | 61793 | 201.130.28.0/23 2804:1968::/33"),
               "own_asn_prefixes": parse_own_asns("61793 | 201.130.30.0/23 2804:1968:8000::/33\n270818 | 200.39.159.0/24 2804:71e4:4000::/34")}
        profile = {"protected_cidrs": ["201.130.30.0/23", "200.39.159.0/24"]}
        self.assertEqual(dict(consolidated_asns(cfg, profile)), {
            "AS61793": ["201.130.28.0/22", "2804:1968::/32"],
            "AS270818": ["200.39.159.0/24", "2804:71e4:4000::/34"]})
        cfg["own_asn_prefixes"] = []
        self.assertIn("Rede própria — ASN não associado", dict(consolidated_asns(cfg, profile)))
        self.assertEqual(dict(consolidated_asns(cfg, profile))["AS61793"],
                         ["201.130.28.0/23", "2804:1968::/33"])

    def test_own_asn_validation(self):
        own = ["201.130.30.0/23"]
        for bad in ("61793 | 201.130.28.0/22", "61793 | 201.130.30.0/24",
                    "61793 | 201.130.28.0/23", "61793 | 201.130.30.0/23\n270818 | 201.130.30.0/23",
                    "61793 | 201.130.30.0/23\n61793 | 200.39.159.0/24"):
            with self.assertRaises(ValueError):
                validate_own_asns(parse_own_asns(bad), own)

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
