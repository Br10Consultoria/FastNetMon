import unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from fmn_filters import cgnat_live as live,cgnat_outbound as c
FACE=dict(index=181,side="input_if",face=1,role="post_nat",name="CGN-IN")
END=datetime(2026,12,14,13,20)
CFG=c.validate({"interfaces":[FACE],"cgnat_pools":["201.130.30.128/25"]})
def sample(**kw):
    return dict(type="FLOW",first="2026-12-14T13:16:00",last="2026-12-14T13:17:00",
        src4_addr="201.130.30.131",dst4_addr="198.51.100.1",proto=17,
        src_port=13500,dst_port=80,input_snmp=181,output_snmp=175,direction=1,
        in_bytes=900000000,in_packets=600000,**kw)
class Tests(unittest.TestCase):
    def test_ports_exact_no_double_count(self):
        event=live.extract(sample(),END-timedelta(minutes=5),END,FACE)
        row,port,_,_=event
        self.assertEqual((row[7],row[8],port),(900000000,600000,13500))
        r=live.analyze_events([event,event],FACE,CFG,CFG["cgnat_pools"])["rank"][0]
        self.assertEqual(r["source_ports"][0]["src_port"],13500)
        self.assertEqual(r["port_evidence"][0]["dst_port"],80)
        self.assertEqual(r["source_ports"][0]["records"],2)
        self.assertEqual(r["peak"]["mbps"],240)
    def test_missing_port_not_invented(self):
        raw=sample();del raw["src_port"]
        event=live.extract(raw,END-timedelta(minutes=5),END,FACE)
        r=live.analyze_events([event],FACE,CFG,CFG["cgnat_pools"])["rank"][0]
        self.assertEqual(r["source_ports"],[])
        self.assertEqual(r["source_port_missing_records"],1)
    def test_face_and_time(self):
        raw=sample();raw["direction"]=0
        self.assertIsNone(live.extract(raw,END-timedelta(minutes=5),END,FACE))
        self.assertIsNone(live.extract(sample(),END,END+timedelta(minutes=5),FACE))
    def test_missing_files_and_late_margin(self):
        import os
        with TemporaryDirectory() as d:
            names=c.expected_names(END-timedelta(minutes=5),END+timedelta(minutes=2),CFG["zone"])
            self.assertEqual(len(names),14)
            path=Path(d)/names[-1];path.write_text("x");os.utime(path,(100,100))
            report=live.collect(CFG,END,folder=d,now=200,decoder=lambda *a,**k:(None,[sample()],1))[0]
            self.assertEqual(report["coverage"]["completed"],1)
            self.assertEqual(report["state"],"incomplete")
            self.assertEqual(report["observed"],1)
    def test_live_end(self):
        self.assertEqual(live.live_end(datetime(2026,12,14,13,23,35,tzinfo=timezone.utc)),END)

    def test_tcp_flags_are_record_evidence(self):
        raw=sample()
        raw.update(proto=6,tcp_flags="S",in_packets=1800000,in_bytes=108000000)
        event=live.extract(raw,END-timedelta(minutes=5),END,FACE,include_flags=True)
        x=live.analyze_events([event],FACE,CFG,CFG["cgnat_pools"])["rank"][0]
        self.assertEqual(x["tcp_flag_evidence"]["S"]["pps"],30000)
        self.assertIn("PPS elevado em registros TCP SYN",x["signals"])
