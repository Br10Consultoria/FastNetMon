from datetime import datetime,timedelta
import unittest
from fmn_filters import soc_simulation as sim, investigation_reports as reports


class Tests(unittest.TestCase):
    def test_missing_never_becomes_positive_under_not(self):
        rule = [("pps", 1, True),("remote_port",443,False)]
        e = dict(detection="c2",details={},remote_port=443)
        self.assertIsNone(sim.evaluate(e,"all",rule))
        self.assertTrue(sim.evaluate(e,"any",rule))
        self.assertIsNone(sim.evaluate(dict(e,detection="nat"),"any",rule))
        self.assertFalse(sim.evaluate(dict(e,detection="flow",pps=22),"all",rule))
        self.assertIsNone(sim.evaluate(dict(e,remote_port=0),"any",rule))

    def test_limits_in_same_event(self):
        rules=sim.conditions(dict(field1="minutes",value1="2",field2="combined",value2="2"))
        e=dict(detection="flow",details=dict(minutes=2,matched_limits=["min_pps","min_mbps"]))
        self.assertTrue(sim.evaluate(e,*rules))
        e["details"]["matched_limits"]=["min_pps","min_pps"]
        self.assertFalse(sim.evaluate(e,*rules))
        for value in ("NaN","-1","0","inf","1.2"):
            with self.assertRaises(ValueError):
                sim.conditions(dict(field1="minutes",value1=value,field2="repeated"))

    def test_bound_and_safe(self):
        with self.assertRaises(ValueError):
            sim.replay(lambda *_:[None]*1001,"8.8.8.8",None,None,"all",[])
        self.assertEqual(reports.safe("  =1+1"),"'  =1+1")

    def test_reports(self):
        t = datetime(2026,1,1)
        item=dict(ip="100.64.1.1",start=t,end=t+timedelta(hours=1),traffic_end=t+timedelta(minutes=57),
                  incomplete=False,priority="Reservado",reasons=["confidencial"],sections={
                  "privado":dict(rows=[["nome do cliente"]]*100,cols=["Nome"],error=False,limited=False)})
        self.assertNotIn("confidencial"," ".join(reports.report_lines(item,True)))
        data=reports.pdf(item)
        self.assertIn(b"/Count 3",data)
        self.assertEqual(data[int(data.split(b"startxref\n")[1].splitlines()[0]):][:4],b"xref")
