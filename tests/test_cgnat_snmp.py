import unittest
from fmn_filters.admin import cgnat_snmp as s
class Tests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(s.parse_values('"25GE0/5/24.4001"\n"CGN-IN"\n123\n10\n20\n30\n0\n123456\n',"CGN-IN")["packets"],60)
        with self.assertRaises(ValueError): s.parse_values("bad\n1\n2\n3\n4\n5\n6","name")
    def test_delta_anomaly(self):
        old=dict(at=1000,identity=["a"],octets=0,packets=0,uptime=1000,discontinuity=0)
        new={**old,"at":1060,"octets":7500000000,"packets":3000000,"uptime":7000}
        hist=[dict(at=1000-60*n,identity=["a"],state="observed",mbps=100,pps=1000) for n in range(10)]
        r=s.delta(old,new,hist)
        self.assertEqual((r["mbps"],r["pps"]),(1000,50000))
        self.assertTrue(r["anomaly"])
        self.assertEqual(s.delta(old,{**new,"discontinuity":5},hist)["state"],"counter_reset")
    def test_missing(self):
        self.assertEqual(s.delta(None,{},[])["state"],"warming")
    def test_direction(self):
        self.assertIn(".1.3.6.1.2.1.31.1.1.1.6.181",s.oids(181,"input_if"))
        self.assertIn(".1.3.6.1.2.1.31.1.1.1.10.181",s.oids(181,"output_if"))
