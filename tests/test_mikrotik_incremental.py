import unittest,json
from unittest.mock import MagicMock,patch
from datetime import datetime,timezone
from fmn_filters import mikrotik_incremental as i,mikrotik_security as s
def row(dst="8.8.8.8",port=445,proto=6,sp=1234,last=2000):
    return ("100.80.5.9",sp,"201.130.30.172",5678,dst,port,"0.0.0.0",0,proto,1000,last,"172.29.29.2",1,2,3,4,500,"")
def factory(*args):
    idx=MagicMock();idx.size.return_value=1
    idx.lookup.side_effect=lambda ip:{("feodo","bot",4444,"")} if ip=="1.1.1.1" else set()
    return idx,{"feodo":"fresh"}
class Tests(unittest.TestCase):
    def test_aggregate_exact_and_sample(self):
        a=i.Accumulator(s.DEFAULT,index_factory=factory)
        a.add(row(),1);a.add(row(sp=5678,last=3000),2)
        a.add(row("1.1.1.1",4444),3);a.add(row("1.1.1.1",443),4)
        d=json.loads(a.payload())
        self.assertEqual(d["accepted"],4)
        self.assertEqual(d["groups"][0]["records"],2)
        self.assertEqual(d["groups"][0]["sample"],[5678,5678,1000,3000])
        self.assertEqual(len(d["threats"]),1)
        self.assertEqual(d["subscribers"][0][-3:],[4,16,2000])
    def test_merge_distinct_and_counts(self):
        a=i.Accumulator(s.DEFAULT,index_factory=factory);a.add(row(),1)
        b=i.Accumulator(s.DEFAULT,index_factory=factory);b.add(row(),1)
        out={};i.merge(out,next(iter(a.groups.values())));i.merge(out,next(iter(b.groups.values())))
        self.assertEqual(len(out),1);self.assertEqual(next(iter(out.values()))["records"],2)
    def test_missing_summary_no_raw_fallback(self):
        now=datetime(2026,12,4,20,6,45,tzinfo=timezone.utc)
        names=s.names_for(*s.window(s.DEFAULT,now))
        done={n:dict(file_id="%064x"%j,accepted=1) for j,n in enumerate(names)}
        c=MagicMock();c.query.return_value=[]
        with patch.object(s,"manifests",return_value=done),patch.object(s,"analyze_legacy") as old:
            result=s.analyze(c,s.DEFAULT,now,incremental=True)
            self.assertEqual(result["state"],"incomplete");self.assertEqual(len(result["summary_missing"]),20)
            old.assert_not_called()
    def test_payload_coverage(self):
        a=i.Accumulator(s.DEFAULT,index_factory=factory);a.add(row(),1)
        c=MagicMock();c.query.return_value=[dict(policy_hash=i.fingerprint(s.DEFAULT),payload=a.payload())]
        data=i.read_files(c,{"a":dict(file_id="a"*64,accepted=1)},s.DEFAULT)
        self.assertEqual(data["missing"],[]);self.assertEqual(data["invalid"],[])
        self.assertEqual(data["subscriber_records"],1)
        data=i.read_files(c,{"a":dict(file_id="a"*64,accepted=2)},s.DEFAULT)
        self.assertEqual(data["invalid"],["a"])
    def test_limit_explicit(self):
        a=i.Accumulator(s.DEFAULT,index_factory=factory)
        with patch.object(i,"MAX_GROUPS",1):
            a.add(row(),1);a.add(row("1.1.1.1",445),2)
        self.assertEqual(a.scan_state,"limit");self.assertEqual(a.groups,{})
    def test_c2_overflow_does_not_discard_scans(self):
        a=i.Accumulator(s.DEFAULT,index_factory=factory)
        a.add(row(),1);a.add(row("1.1.1.1",4444),2)
        data=json.loads(a.payload())
        another=dict(data["threats"][0],remote_ip="1.1.1.2")
        data["threats"].append(another)
        c=MagicMock();c.query.return_value=[dict(policy_hash=i.fingerprint(s.DEFAULT),payload=json.dumps(data))]
        with patch.object(i,"MAX_WINDOW_GROUPS",1):
            got=i.read_files(c,{"a":dict(file_id="a"*64,accepted=2)},s.DEFAULT)
        self.assertTrue(got["c2_overflow"])
        self.assertEqual(len(got["scan"]),1)
        self.assertEqual(got["threats"],[])
