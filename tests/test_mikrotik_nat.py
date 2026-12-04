import io,unittest,time
from fmn_filters import mikrotik_nat as n
class Tests(unittest.TestCase):
    def test_stream(self):
        self.assertEqual(list(n.stream_json(io.StringIO('[{"a":1}, {"b":2}]'))),[{"a":1},{"b":2}])
        self.assertEqual(list(n.stream_json(io.StringIO('[]'))),[])
        for bad in ('[{}','[{},]','[{}] x','{}'):
            with self.assertRaises(ValueError): list(n.stream_json(io.StringIO(bad)))
    def test_nat(self):
        now=time.time()
        r=dict(type="FLOW",proto=6,src4_addr="100.80.5.172",src4_xlt_ip="201.130.30.172",dst4_addr="8.8.8.8",src_port=55816,src_xlt_port=12907,dst_port=443,sampled=0,first=now,last=now,ip4_router="172.29.29.2",export_sysid=1,input_snmp=2,output_snmp=3,in_packets=1,in_bytes=60)
        row,reason=n.normalize(r,now)
        self.assertEqual(reason,"accepted")
        self.assertEqual(row[:6],("100.80.5.172",55816,"201.130.30.172",12907,"8.8.8.8",443))
        self.assertEqual(len(row)+2,len(n.COLS))
        self.assertEqual(n.normalize(dict(r,src4_xlt_ip="0.0.0.0"),now)[1],"no_public_translation")
        self.assertEqual(n.normalize(dict(r,sampled=1),now)[1],"sampled")
        self.assertEqual(n.normalize(dict(r,first=now+1),now)[1],"invalid_time")
    def test_lookup_bound(self):
        from unittest.mock import MagicMock
        c=MagicMock();c.query.return_value=[]
        r=n.lookup(c,"201.130.30.172",12907,6,"2026-12-04T14:35:44.528+00:00","8.8.8.8",443)
        sql,args=c.query.call_args.args[:2]
        self.assertIn("FINAL",sql)
        self.assertIn(n.FILES,sql)
        self.assertEqual(args["port"],12907)
        self.assertFalse(r["rows"])

    def test_lookup_requires_offset(self):
        from unittest.mock import MagicMock
        for at in ("2026-12-04T14:35:44.528","1234567890"):
            with self.assertRaises(ValueError): n.lookup(MagicMock(),"201.130.30.172",12907,6,at)

    def test_stream_chunk_boundaries(self):
        import json
        rows=[{"text":"a"*1100,"n":i} for i in range(130)]
        self.assertEqual(list(n.stream_json(io.StringIO(json.dumps(rows)))),rows)
        with self.assertRaises(ValueError):
            list(n.stream_json(io.StringIO('[{"x":"'+("a"*270000)+'"}]')))
        for bad in ("[", "[1]", "[{},", "[{}] []"):
            with self.assertRaises(ValueError): list(n.stream_json(io.StringIO(bad)))
    def test_cache_repeated_values(self):
        n.cached_ip.cache_clear()
        self.assertEqual(n.cached_ip("8.8.8.8"),n.cached_ip("8.8.8.8"))
        self.assertEqual(n.cached_ip.cache_info().hits,1)
