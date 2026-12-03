import unittest
from datetime import datetime,timedelta
from ipaddress import ip_network
from unittest.mock import MagicMock
from fmn_filters import udp_watch as u

class Tests(unittest.TestCase):
    def setUp(self):
        self.end=datetime(2026,12,3,16,20)
        self.cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]}}
        self.nets=[(ip_network("192.0.2.0/24"),"Cliente")]
    def row(self,i=1,port=161):
        return dict(src_ip="192.0.2.1",dst_ip="198.51.100.%d"%i,dst_port=port,input_if=203,output_if=175,records=1,first=self.end,last=self.end,network="Cliente")
    def test_query(self):
        sql,args=u.query(self.cfg,self.nets,self.end-timedelta(minutes=10),self.end,"out")
        self.assertIn("protocol IN ('udp','17')",sql)
        self.assertIn("output_if IN",sql)
        self.assertEqual(sql.count("%s"),len(args))
        self.assertEqual(args[-len(u.PORTS)-1:-1],u.PORTS)
    def test_patterns_and_common_services(self):
        rows=[self.row(i) for i in range(1,13)]
        self.assertFalse(u.findings(rows[:11]+rows[:1],"out"))
        self.assertEqual(u.findings(rows,"out")[0]["destinations"],12)
        self.assertFalse(u.findings([self.row(i,53) for i in range(1,30)],"out"))
        self.assertFalse(u.findings([self.row(i,443) for i in range(1,30)],"out"))
        self.assertEqual(u.findings([self.row(1,p) for p in u.PORTS[:6]],"out")[0]["kind"],"vertical")
    def test_dry_run_and_failure(self):
        db=MagicMock();cur=db.cursor.return_value.__enter__.return_value;cur.fetchall.return_value=[]
        u.run(db,self.cfg,{"protected_cidrs":["192.0.2.0/24"]},end=self.end,dry_run=True)
        self.assertEqual(cur.execute.call_count,2);db.commit.assert_not_called()
        cur.fetchall.side_effect=RuntimeError("timeout")
        with self.assertRaises(RuntimeError): u.run(db,self.cfg,{"protected_cidrs":["192.0.2.0/24"]},end=self.end)
        db.rollback.assert_called_once();db.commit.assert_not_called()
