import unittest
from datetime import datetime
from ipaddress import ip_network
from fmn_filters import port_investigation as p
class Tests(unittest.TestCase):
    def setUp(self):
        self.cfg={"source":"huawei","observation_ifindexes":{"in":[175,187],"out":[175,187]}}
        self.o=dict(start=datetime(2026,12,3,17),end=datetime(2026,12,3,18),direction="out",protocol="tcp",group="Cliente",src=ip_network("45.238.171.77"),dst=None,port=9200,asn=62610,country="",iface=None)
    def test_filters(self):
        sql,args=p.build_query(self.cfg,[(ip_network("45.238.170.0/23"),"Cliente")],self.o)
        self.assertEqual(sql.count("%s"),len(args))
        self.assertIn("output_if IN",sql);self.assertIn("dst_asn=%s",sql)
        self.assertIn("45.238.171.77",args);self.assertNotIn("45.238.171.77",sql)
    def test_reverse(self):
        sql,args=p.reverse_query(self.cfg,self.o,[("45.238.171.77","98.96.225.193","tcp")])
        self.assertEqual(sql.count("%s"),len(args))
        self.assertEqual(args[2],0);self.assertIn("input_if IN",sql)
        self.assertEqual(args[-4:],("98.96.225.193","45.238.171.77","tcp","6"))
        self.assertNotIn("dst_port=",sql)
    def test_csv(self):
        row={k:"=formula" for k in p.FIELDS+("network","reverse","reverse_records","reverse_bytes")}
        self.assertIn("'=formula",p.export({"rows":[row]}))
