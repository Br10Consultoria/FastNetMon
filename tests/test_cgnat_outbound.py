import unittest
from datetime import datetime,timezone
from fmn_filters import cgnat_outbound as c
FACE=dict(index=181,side="input_if",face=1,role="post_nat",name="CGN-IN")
T=datetime(2026,12,14,11)
def row(src,dst,proto,port,mbps,pps=1000):
    return (T,src,dst,proto,port,181,175,mbps*60*1e6/8,pps*60,2)
class Tests(unittest.TestCase):
    def test_volume_and_udp80(self):
        rows=[row("201.130.30.131","198.51.100."+str(i),"udp",80,50) for i in range(1,4)]
        x=c.analyze(rows,FACE,c.LIMITS,pools=["201.130.30.131/32"])["rank"][0]
        self.assertEqual(x["category"],"CGNAT compartilhado")
        self.assertEqual(x["peak"]["mbps"],150)
        self.assertEqual(x["udp80_mbps"],30)
        self.assertEqual(len(x["signals"]),2)
    def test_scan_counts_not_extrapolated(self):
        rows=[row("100.80.6.3","198.51.100."+str(i),"tcp",5555,.01,pps=10) for i in range(1,31)]
        x=c.analyze(rows,{**FACE,"role":"pre_nat"},c.LIMITS)["rank"][0]
        self.assertEqual(x["category"],"origem privada observada")
        self.assertEqual(x["horizontal"],dict(count=30,port=5555))
        self.assertEqual(x["signals"],["padrao horizontal"])
    def test_packet_rate_independent_of_volume(self):
        rows=[row("100.80.6.3","198.51.100."+str(i),"tcp",5555,1,pps=1000) for i in range(1,31)]
        x=c.analyze(rows,{**FACE,"role":"pre_nat"},c.LIMITS)["rank"][0]
        self.assertEqual(x["peak_pps"]["pps"],30000)
        self.assertEqual(x["signals"],["volume de saida elevado","padrao horizontal"])
    def test_explicit_local_pool(self):
        cfg=c.validate({"interfaces":[FACE],"cgnat_pools":["201.130.30.128/25"]})
        self.assertEqual(c.effective_pools(cfg,{"cgnat_pools":["192.0.2.0/24"]}),["201.130.30.128/25"])
        self.assertEqual(c.effective_pools(c.validate({"interfaces":[FACE]}),{"cgnat_pools":["192.0.2.0/24"]}),["192.0.2.0/24"])
        rows=[row("201.130.30."+str(i),"198.51.100.1","udp",80,50) for i in (97,131,145,203)]
        by_ip={x["src"]:x["category"] for x in c.analyze(rows,FACE,c.LIMITS,pools=cfg["cgnat_pools"])["rank"]}
        self.assertEqual(by_ip["201.130.30.97"],"origem IP observada")
        for i in (131,145,203):
            self.assertEqual(by_ip["201.130.30."+str(i)],"CGNAT compartilhado")
        with self.assertRaises(ValueError): c.validate({"interfaces":[FACE],"cgnat_pools":["2001:db8::/32"]})
        with self.assertRaises(ValueError): c.validate({"interfaces":[FACE],"cgnat_pools":["201.130.30.131/25"]})
    def test_vertical_per_destination(self):
        rows=[row("192.0.2.1","198.51.100.1","udp",i,.01) for i in range(100,120)]
        x=c.analyze(rows,FACE,c.LIMITS)["rank"][0]
        self.assertIn("padrao vertical",x["signals"])
    def test_infra_not_hidden(self):
        x=c.analyze([row("201.130.30.97","198.51.100.1","udp",80,300)],FACE,c.LIMITS,["201.130.30.97/32"])["rank"][0]
        self.assertEqual(x["category"],"infraestrutura/mascaramento")
        self.assertTrue(x["signals"])
    def test_coverage_names(self):
        end=c.closed_end(datetime(2026,12,14,11,6,tzinfo=timezone.utc))
        names=c.expected_names(end-c.timedelta(minutes=5),end,"America/Bahia")
        self.assertEqual((len(names),names[0],names[-1]),(10,"nfcapd.20261214075500","nfcapd.20261214075930"))
    def test_face_validation(self):
        self.assertEqual(c.validate({"interfaces":[FACE]})["interfaces"],[FACE])
        with self.assertRaises(ValueError): c.validate({"interfaces":[{**FACE,"side":"unsafe"}]})
        with self.assertRaises(ValueError): c.validate({"interfaces":[FACE,FACE]})
    def test_query_one_face(self):
        from unittest.mock import Mock
        cur=Mock();cur.fetchall.return_value=[]
        c.read_rows(cur,FACE,T,T+c.timedelta(minutes=5))
        stmt,args=cur.execute.call_args.args
        self.assertIn("input_if=%s AND netflow_direction=%s",stmt)
        self.assertEqual(args[2:4],(181,1))
    def test_incomplete_no_analysis(self):
        from unittest.mock import MagicMock,patch
        db=MagicMock()
        with patch.object(c,"coverage",return_value={"missing":["x"],"completed":9,"expected":10}),patch.object(c,"read_rows") as read:
            result=c.run(db,c.validate({"interfaces":[FACE]}),T,dry=True)
        read.assert_not_called()
        self.assertEqual(result[0]["state"],"incomplete")

    def test_common_https_not_scan_but_volume_still_detected(self):
        rows=[row("192.0.2.1","198.51.100."+str(i),"tcp",443,10,pps=10) for i in range(1,31)]
        x=c.analyze(rows,FACE,c.LIMITS)["rank"][0]
        self.assertEqual(x["signals"],["volume de saida elevado"])
        self.assertEqual(x["severity"],"high")
        rows=[row("192.0.2.1","198.51.100."+str(i),"udp",443,.01,pps=10) for i in range(1,31)]
        self.assertEqual(c.analyze(rows,FACE,c.LIMITS)["rank"][0]["signals"],[])

    def test_summary_public_signals_only(self):
        cfg=c.validate({"interfaces":[FACE],"cgnat_pools":["201.130.30.128/25"]})
        face=cfg["interfaces"][0]
        r=c.analyze([row("201.130.30.131","198.51.100.1","udp",80,300),
                     row("100.80.6.3","198.51.100.1","udp",80,300)],face,c.LIMITS,pools=cfg["cgnat_pools"])
        r.update(interface=face,state="observed")
        rows=c.summary_rows(r,T)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][2],"201.130.30.131")
        self.assertEqual(len(rows[0]),9)
        self.assertEqual(c.summary_rows({**r,"state":"incomplete"},T),[])

    def test_distributed_repeated_target_groups(self):
        rows=[]
        for i in (1,2,3):
            for src in ("201.130.30.145","201.130.30.203"):
                row_data=list(row(src,"198.51.100."+str(i),"udp",8000,20,4000))
                row_data[0]=T+c.timedelta(minutes=i)
                rows.append(tuple(row_data))
        result=c.analyze(rows,FACE,c.LIMITS,pools=["201.130.30.128/25"])
        self.assertEqual(result["signals"],2)
        self.assertEqual(len(result["distributed"]),3)
        for x in result["rank"]:
            self.assertEqual(x["severity"],"high")
            self.assertIn("origens recorrentes em destinos distintos",x["signals"])
        self.assertEqual(result["distributed"][0]["origin_count"],2)
        self.assertEqual(result["distributed"][0]["mbps"],40)

    def test_distributed_does_not_infer_shared_ip_as_two_origins(self):
        rows=[row("201.130.30.145","198.51.100.1","udp",8000,20,4000)]*2
        result=c.analyze(rows,FACE,c.LIMITS,pools=["201.130.30.128/25"])
        self.assertEqual(result["distributed"],[])

    def test_icmp_volume_independent_of_tcp_udp(self):
        result=c.analyze([row("201.130.30.145","198.51.100.1","icmp",0,1,30000)],
                         FACE,c.LIMITS,pools=["201.130.30.128/25"])
        self.assertIn("volume ICMP elevado",result["rank"][0]["signals"])
