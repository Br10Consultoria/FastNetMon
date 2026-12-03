import unittest
from datetime import datetime,timedelta
from fmn_filters import bgp_watch as b

class Tests(unittest.TestCase):
    def test_two_minutes_and_scope(self):
        t=datetime(2026,12,3,17,0)
        c=[dict(name="Cliente",asn=268341,cidrs=["45.238.170.0/23"])]
        row=(t,"45.238.171.1","udp",175,3600000,3600000000,9,50)
        rows=[row,(t+timedelta(minutes=1),*row[1:])]
        self.assertEqual(b.detect(rows,c,t)[0][:5],(268341,"Cliente","45.238.171.1","udp",175))
        self.assertFalse(b.detect(rows[:1],c,t))
        self.assertFalse(b.detect(rows,[],t))
        sql,args=b.query(dict(source="huawei",observation_ifindexes={"in":[175]}),c,t,t+timedelta(minutes=2))
        self.assertIn("netflow_direction=0",sql)
        self.assertEqual(args[2],175)
    def test_no_mixing_interfaces(self):
        t=datetime(2026,12,3,17,0)
        c=[dict(name="Cliente",asn=268341,cidrs=["45.238.170.0/23"])]
        rows=[(t,"45.238.171.1","udp",175,3600000,3600000000,9,50),(t+timedelta(minutes=1),"45.238.171.1","udp",187,3600000,3600000000,9,50)]
        self.assertFalse(b.detect(rows,c,t))
