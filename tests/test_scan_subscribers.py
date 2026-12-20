"""Correlacao conservadora dos achados com o rollup privado CGNAT."""
import unittest
from datetime import datetime
from unittest.mock import patch

from fmn_filters import scan_subscribers as ss

CFG = {"source":"huawei","keep_ports":{"below":1024,"extra":[]}}
END = datetime(2026,12,20,14,40,0)
EVENT = (END,29,1,29,{"evidence":[
    {"dst_ip":"102.244.116.39","dst_port":22,"records":1},
    {"dst_ip":"20.247.228.219","dst_port":22,"records":1}],
    "truncated":False})


class MockScope:
    def __init__(self, name="cgnat_pool"):
        self.name=name
    def classify(self,ip):
        return (self.name,"NAT-POOL-09" if self.name=="cgnat_pool" else "",32)


class SubscriberCandidateTests(unittest.TestCase):
    def call(self,key,events,rows=(),scope="cgnat_pool",protocol="tcp"):
        calls=[]
        def query(sql,args):
            calls.append((sql,args))
            return rows
        with patch.object(ss,"build_scopes",return_value=MockScope(scope)):
            result=ss.candidate_windows(query,key,events,CFG,{},protocol)
        return result,calls

    def test_public_cgnat_scan_is_bounded_and_not_forensic(self):
        rows=[("100.64.68.214",2,4,datetime(2026,12,20,14,33),datetime(2026,12,20,14,35)),
              ("",1,2,datetime(2026,12,20,14,35),datetime(2026,12,20,14,35))]
        result,calls=self.call(("45.238.171.120","out","horizontal","22"),[EVENT],rows)
        self.assertEqual(result["state"],"candidates")
        self.assertEqual(result["windows"][0]["candidates"][0]["ip"],"100.64.68.214")
        self.assertEqual(result["windows"][0]["unresolved_records"],2)
        self.assertTrue(result["incomplete"])
        self.assertIn("não há identificação forense",result["reason"])
        self.assertEqual(len(calls),1)
        query,args=calls[0]
        self.assertIn("FORCE INDEX (ix_flow_local_time)",query)
        self.assertIn("scope='cgnat_pool'",query)
        self.assertIn("remote_port=%s",query)
        self.assertIn("max_statement_time=2",query)
        self.assertEqual(query.count("%s"),len(args))
        self.assertNotIn("45.238.171.120",query)
        self.assertEqual(args[1],"45.238.171.120")
        self.assertEqual(args[3],22)
        self.assertEqual(args[-3:-1],("102.244.116.39","20.247.228.219"))

    def test_port_9200_is_not_attributed(self):
        result,calls=self.call(("45.238.171.120","out","horizontal","9200"),[
            (END,7,1,8,{"evidence":[{"dst_ip":"199.190.45.190","dst_port":9200}]})])
        self.assertEqual(result["state"],"port_collapsed")
        self.assertIn("0 em orby_flow_minute",result["reason"])
        self.assertEqual(calls,[])

    def test_protected_fallback_and_inbound_not_attributed(self):
        result,calls=self.call(("45.238.171.3","out","horizontal","22"),[EVENT],scope="dedicated")
        self.assertEqual(result["state"],"not_applicable")
        self.assertEqual(calls,[])
        result,calls=self.call(("45.238.171.120","in","horizontal","22"),[EVENT])
        self.assertEqual(result["state"],"not_applicable")
        self.assertEqual(calls,[])

    def test_only_matching_evidence_and_three_windows(self):
        events=[(END,100,1,40,{"evidence":[
            {"dst_ip":"192.0.2.1","dst_port":22},
            {"dst_ip":"192.0.2.2","dst_port":23},
            {"dst_ip":"invalid","dst_port":22}],
            "truncated":True}) for _ in range(5)]
        result,calls=self.call(("45.238.171.120","out","horizontal","22"),events)
        self.assertEqual(len(result["windows"]),3)
        self.assertEqual(len(calls),3)
        self.assertTrue(result["incomplete"])
        self.assertEqual(calls[0][1][-2],"192.0.2.1")

    def test_no_evidence_no_queries(self):
        result,calls=self.call(("45.238.171.120","out","horizontal","22"),[
            (END,5,1,5,{"evidence":[]})])
        self.assertEqual(result["state"],"unresolved")
        self.assertTrue(result["incomplete"])
        self.assertEqual(calls,[])


if __name__=="__main__":
    unittest.main()
