import unittest
from datetime import datetime,timezone
from fmn_filters import bgp_security_report as br
class Tests(unittest.TestCase):
    def test_scope_and_bindings(self):
        calls=[]
        def q(sql,args):
            calls.append((sql,args))
            return [(0,)] if "SELECT COUNT(*)" in sql else []
        cfg={"transit_customers":[dict(name="Cliente",asn=268341,cidrs=["45.238.170.0/23"])]}
        r=br.collect(q,cfg,{"protected_cidrs":[]},0,24,datetime(2026,12,4,14,tzinfo=timezone.utc))
        self.assertEqual(r["label"],"Cliente / AS268341")
        self.assertTrue(r["incomplete"])
        self.assertEqual(len(r["sections"]),5)
        for sql,args in calls:
            self.assertEqual(sql.count("%s"),len(args))
            self.assertNotIn("Cliente",sql)
        scans=[(s,a) for s,a in calls if "orby_scan_findings" in s or "orby_udp_findings" in s]
        self.assertTrue(all("JSON_LENGTH" in s and "BINARY" in s for s,a in scans))
        self.assertTrue(all("orby_ip_pairs_minute" not in s for s,a in calls))
    def test_invalid_customer(self):
        with self.assertRaises(ValueError): br.collect(None,{},{"protected_cidrs":[]},0,24)
    def test_csv_formula_escape(self):
        r=dict(label="=evil",start="a",end="b",coverage=[],sections=[dict(title="s",total=1,limited=False,columns=["x"],rows=[["@evil"]])])
        self.assertIn("'=evil",br.render_csv(r));self.assertIn("'@evil",br.render_csv(r))
