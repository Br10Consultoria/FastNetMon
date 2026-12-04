import unittest
from datetime import datetime,timezone
from unittest.mock import patch
from ipaddress import ip_network
from fmn_filters import ip_evidence as ie
class Tests(unittest.TestCase):
    def test_scoped_parameters_and_no_false_clean(self):
        calls=[]
        def q(sql,args):
            calls.append((sql,args))
            if "orby_threat_hits" in sql: raise RuntimeError("offline")
            return []
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]}}
        with patch.object(ie.sw,"networks",return_value=[(ip_network("192.0.2.0/24"),"Cliente")]):
            r=ie.collect(q,cfg,{},"192.0.2.1",6,datetime(2026,12,3,21,tzinfo=timezone.utc))
        self.assertTrue(r["incomplete"])
        self.assertTrue(r["sections"]["Reputação / C2 — comunicação registrada (saída)"]["error"])
        self.assertEqual(r["owner"],[("192.0.2.0/24","Cliente")])
        for sql,args in calls:
            self.assertEqual(sql.count("%s"),len(args))
            self.assertNotIn("192.0.2.1",sql)
    def test_public_ptr_not_automatic(self):
        from fmn_filters.admin.ptr_lookup import lookup
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as d:
            self.assertEqual(lookup("8.8.8.8",d)["status"],"Ainda não consultado")
            self.assertEqual(lookup("10.0.0.1",d,True)["names"],[])

    def test_indexed_disjoint_flow_queries(self):
        calls=[]
        def q(sql,args):
            calls.append((sql,args));return []
        cfg={"source":"huawei","observation_ifindexes":{"in":[175],"out":[175]}}
        with patch.object(ie.sw,"networks",return_value=[(ip_network("192.0.2.0/24"),"Cliente")]):
            r=ie.collect(q,cfg,{},"192.0.2.1",24,datetime(2026,12,4,12,tzinfo=timezone.utc))
        self.assertFalse(r["incomplete"])
        flow=[(s,a) for s,a in calls if "UNION ALL" in s]
        self.assertEqual(len(flow),2)
        for s,a in flow:
            self.assertIn("FORCE INDEX (ix_pairs_src_time)",s)
            self.assertIn("FORCE INDEX (ix_pairs_dst_time)",s)
            self.assertIn("dst_ip=%s AND src_ip<>%s",s)
            self.assertEqual(s.count("%s"),len(a))
    def test_report_discloses_errors(self):
        r=dict(ip="192.0.2.1",start="a",end="b",traffic_end="b",owner=[],priority="Revisar",reasons=[],incomplete=True,sections={"Teste":dict(cols=(),rows=[],limited=False,error=True,reason="Limite de tempo (SQL 1969)")})
        self.assertIn("SQL 1969",ie.render_report(r))
        self.assertIn("Não é confirmação",ie.render_report(r))
