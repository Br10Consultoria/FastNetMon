import unittest
from datetime import datetime,timezone,timedelta
from fmn_filters import scan_policy as sp,scan_watch as sw
from fmn_filters.scan_coverage import coverage
class Tests(unittest.TestCase):
    def test_policy_keeps_smtp_and_annotates_without_suppression(self):
        end=datetime.now(timezone.utc).replace(tzinfo=None)
        policy=sp.validate({"horizontal_min":6,"extra_ports":[65000],"known":[{"src":"192.0.2.1","dst":"198.51.100.0/24","port":65000,"direction":"out","reason":"Aplicação validada","expires":(end+timedelta(days=1)).date().isoformat()}]})
        rows=[dict(src_ip="192.0.2.1",dst_ip="198.51.100.%d"%i,dst_port=65000,input_if=1,output_if=2,records=1,first=end,last=end,network="Cliente") for i in range(1,7)]
        self.assertFalse(sw.findings(rows[:5],"out",policy=policy,end=end))
        out=sw.findings(rows,"out",policy=policy,end=end)
        self.assertEqual(out[0]["known_pairs"],6)
        self.assertEqual(out[0]["destinations"],6)
        self.assertEqual(out[0]["severity"],"suspeito")
        row={**rows[0],"dst_port":25}
        self.assertEqual(sw.findings([row],"out",policy=policy,end=end)[0]["kind"],"smtp25")
    def test_validation(self):
        with self.assertRaises(ValueError): sp.validate({"horizontal_min":1})
        with self.assertRaises(ValueError): sp.validate({"extra_ports":[0]})
    def test_coverage(self):
        now=datetime(2026,12,3,16,24,tzinfo=timezone.utc)
        end=datetime(2026,12,3,16,20)
        r=coverage(lambda sql,a:[(end,0,0)],1,now)
        self.assertEqual((r["expected"],r["processed"],len(r["missing"]),len(r["empty"])),(6,1,5,1))
