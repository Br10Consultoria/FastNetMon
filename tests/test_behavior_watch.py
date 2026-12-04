import unittest
from datetime import datetime,timedelta
from ipaddress import ip_network
from fmn_filters import behavior_watch as bw,udp_policy as up,udp_watch as uw
class Tests(unittest.TestCase):
    def test_policy(self):
        self.assertEqual(up.validate({}),up.DEFAULT)
        for p in (53,123,443):
            with self.assertRaises(ValueError): up.validate(dict(ports=[p]))
        with self.assertRaises(ValueError): up.validate(dict(horizontal_min=1))
    def row(self,i,network="Cliente",src="192.0.2.1",dst=None):
        return dict(src_ip=src,dst_ip=dst or "198.51.100.%d"%i,dst_port=9200,input_if=203,output_if=175,records=1,first="a",last="b",slice=i%6,network=network)
    def test_distinct_and_persistence(self):
        rows=[self.row(i) for i in range(1,13)]
        self.assertFalse(bw.analyze(rows[:11]+rows[:1],"tcp","out"))
        f=bw.analyze(rows,"tcp","out")
        self.assertEqual((f[0]["kind"],f[0]["peers"],f[0]["slices"]),("persistent",12,6))
        self.assertFalse(bw.analyze(rows,"udp","out"))
        self.assertFalse(bw.analyze([dict(r,slice=1) for r in rows],"tcp","out"))
    def test_distributed_network_scope(self):
        rows=[self.row(i,src="192.0.2.%d"%i,dst="198.51.100.1") for i in range(1,13)]
        self.assertEqual(bw.analyze(rows,"tcp","in")[0]["kind"],"distributed")
        self.assertFalse(bw.analyze([dict(r,network=str(i%2)) for i,r in enumerate(rows)],"tcp","in"))
    def test_bound_query(self):
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]}}
        end=datetime(2026,12,4,12)
        s,a=bw.query(cfg,[(ip_network("192.0.2.0/24"),"Cliente")],end-timedelta(hours=1),end,"out","udp",[161,162])
        self.assertEqual(s.count("%s"),len(a))
        self.assertIn("protocol IN ('udp','17')",s)
        self.assertIn("DIV 10",s)
        self.assertEqual(a[-3:],(161,162,bw.MAX_ROWS+1))
    def test_low_volume_distinguished(self):
        rows=[self.row(i) for i in range(1,13)]
        f=bw.analyze(rows,"tcp","out")[0]
        self.assertTrue(f["low_volume"])
        self.assertEqual(f["peak_slice_peers"],2)
        self.assertFalse(bw.analyze(rows,"tcp","out",horizontal_min=2)[0]["low_volume"])
    def test_failure_no_partial_writes(self):
        from unittest.mock import MagicMock,patch
        db=MagicMock();cur=db.cursor.return_value.__enter__.return_value
        cur.fetchall.side_effect=[[],RuntimeError("timeout")]
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]}}
        with patch.object(bw.sw,"networks",return_value=[(ip_network("192.0.2.0/24"),"Cliente")]):
            with self.assertRaises(RuntimeError): bw.run(db,cfg,{},end=datetime(2026,12,4,12))
        db.rollback.assert_called_once()
        db.commit.assert_not_called()
        self.assertFalse(any(call.args[0].startswith(("INSERT","DELETE")) for call in cur.execute.call_args_list))
