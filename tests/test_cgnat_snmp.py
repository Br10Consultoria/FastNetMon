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

    def test_dual_direction_one_get(self):
        self.assertEqual(len(s.oids(181,"input_if",both=True)),12)
        data='"if"\n"CGN-IN"\n100\n1\n2\n3\n0\n1000\n200\n4\n5\n6\n'
        v=s.parse_values(data,"CGN-IN")
        self.assertEqual(v["packets"],6)
        self.assertEqual(v["opposite"]["packets"],15)
    def test_window_comparison_rejects_missing_flow_minutes(self):
        from datetime import datetime,timezone
        t=datetime(2026,12,14,11,tzinfo=timezone.utc).timestamp()
        report=dict(begin="2026-12-14 11:00:00",end="2026-12-14 11:05:00",state="observed",
                    minutes=[dict(mbps=50,pps=1000)]*5)
        snmp=[dict(state="observed",at=t+i*60,seconds=60,mbps=100,pps=2000) for i in range(1,6)]
        self.assertEqual(s.compare_window(report,snmp)["mbps_ratio"],.5)
        self.assertEqual(s.compare_window(report,snmp[:2])["state"],"snmp_incomplete")
        self.assertEqual(s.compare_window({**report,"minutes":[]},snmp)["state"],"flow_minutes_incomplete")
