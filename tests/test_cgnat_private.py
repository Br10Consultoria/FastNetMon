import json
import unittest
from datetime import datetime,timezone,timedelta
from ipaddress import IPv4Network
from fmn_filters import cgnat_private as p,cgnat_outbound as c,cgnat_live as live

T=datetime(2026,12,15,12,39)
FACE=dict(index=181,side="input_if",face=1,role="post_nat",name="CGN-IN")
CFG=c.validate(dict(interfaces=[FACE],cgnat_pools=["201.130.30.128/25"]))
START=datetime(2026,12,14,tzinfo=timezone.utc)
END=START+timedelta(days=7)
PUB=IPv4Network("201.130.30.128/25")
SNAP=(START,END,[(IPv4Network(net),PUB,proto,lo,hi)
                for net,lo,hi in (("100.80.6.0/25",13120,14127),("100.80.7.0/25",15136,16143))
                for proto in ("tcp","udp")])

def event(port,proto="tcp",dst="198.51.100.1",dport=443,mbps=20,pps=2000,flag="PA",minute=T):
    last=minute.replace(tzinfo=timezone.utc).timestamp()
    row=(minute,"201.130.30.131",dst,proto,dport,181,175,mbps*60*1e6/8,pps*60,1)
    return row,port,last-30,last,flag

class PrivateTests(unittest.TestCase):
    def test_bulk_https_not_attack_and_not_mixed_with_other_clients(self):
        events=[event(15332,mbps=331.35,pps=28057.6,flag="A"),
                event(13783,mbps=.1,pps=10)]
        r,summary=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertEqual(r["mapped_records"],2)
        # Port diversity uses every unambiguous NETMAP attribution,
        # including subscribers without attack signals.
        self.assertEqual(r["port_activity"]["groups"],2)
        self.assertTrue(all(x["distinct_ports"]==1 for x in r["port_activity"]["rows"]))
        rank={x["src"]:x for x in r["rank"]}
        bulk=rank["100.80.7.3"]
        self.assertEqual(bulk["classification"],"bulk_compatible")
        self.assertEqual(bulk["severity"],"review")
        self.assertEqual(bulk["peak"]["mbps"],331.35)
        self.assertEqual(bulk["port_evidence"][0]["src_port"],15332)
        self.assertEqual(rank["100.80.6.3"]["severity"],"observed")
        public=live.analyze_events(events,FACE,CFG,CFG["cgnat_pools"],summary)
        self.assertEqual(public["rank"][0]["severity"],"review")
        self.assertNotIn("100.80.",json.dumps(public))

    def test_high_port_diversity_maps_https_destinations_without_alert(self):
        events=[event(13120+i,dst="63.140.38.248",
                      dport=443,mbps=.01,pps=1)
                for i in range(25)]
        report,_=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertEqual(report["signals"],0)
        activities=report["port_activity"]
        details=activities["destination_rows"]
        self.assertEqual(len(details),1)
        self.assertEqual(details[0]["private_ip"],"100.80.6.3")
        self.assertEqual(details[0]["remote_ip"],"63.140.38.248")
        self.assertEqual(details[0]["remote_port"],443)
        self.assertEqual(details[0]["distinct_ports"],25)

    def test_netmap_keeps_tcp_flags_without_marking_attack(self):
        events=[event(13120+i, dst="2.19.250.175", dport=443,
                      mbps=.01, pps=1, flag="A" if i < 24 else "AP")
                for i in range(26)]
        result,_=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertEqual(result["signals"],0)
        details=result["port_activity"]["destination_rows"]
        self.assertEqual(len(details),1)
        self.assertEqual(details[0]["tcp_flags_summary"],"A:24,AP:2")

    def test_correlate_private_ips_even_sharing_one_public_ip(self):
        events=[]
        for dst,dport in (("198.51.100.1",443),("198.51.100.2",8068)):
            for port in (13783,15332):
                events.append(event(port,proto="udp",dst=dst,dport=dport,mbps=20,pps=4000,flag=""))
        r,summary=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertEqual(r["signals"],2)
        self.assertEqual(len(r["distributed"]),2)
        self.assertTrue(all(x["severity"]=="high" for x in r["rank"]))
        public=live.analyze_events(events,FACE,CFG,CFG["cgnat_pools"],summary)
        self.assertEqual(public["rank"][0]["classification"],"private_candidate")
        self.assertNotIn("100.80.",json.dumps(public))

    def test_small_syn_keeps_high_priority(self):
        events=[event(15332,mbps=14.4,pps=30000,flag="S")]
        r,_=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertEqual(r["rank"][0]["classification"],"possible_attack")
        self.assertIn("PPS elevado em registros TCP SYN",r["rank"][0]["signals"])

    def test_missing_or_expired_mapping_does_not_invent_private_ip(self):
        events=[event(None,mbps=14.4,pps=30000,flag="S"),event(15332)]
        r,summary=p.analyze_private(events,FACE,CFG,(START,START+timedelta(hours=1),SNAP[2]))
        self.assertEqual(r["mapped_records"],0)
        self.assertEqual(r["rank"],[])
        self.assertEqual(r["mapping_states"],{"missing_transport":1,"outside_validity":1})
        public=live.analyze_events(events,FACE,CFG,CFG["cgnat_pools"],summary)
        self.assertEqual(public["rank"][0]["severity"],"high")

    def test_ambiguous_mapping_not_attributed(self):
        r,_=p.analyze_private([event(15332)],FACE,CFG,(START,END,SNAP[2]*2))
        self.assertEqual(r["mapped_records"],0)
        self.assertEqual(r["mapping_states"],{"ambiguous":1})

    def test_common_https_group_not_high_by_volume_only(self):
        events=[event(port,dst=dst,mbps=20,pps=1700) for port in (13783,15332)
                for dst in ("198.51.100.1","198.51.100.2")]
        r,_=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertEqual(len(r["distributed"]),2)
        self.assertTrue(all(x["severity"]=="review" for x in r["rank"]))

    def test_aggregate_small_packet_pressure_still_visible(self):
        events=[event(port,mbps=7.2,pps=15000,flag="A") for port in (13783,15332)]
        r,summary=p.analyze_private(events,FACE,CFG,SNAP)
        self.assertFalse(any(x["severity"]=="high" for x in r["rank"]))
        pub=live.analyze_events(events,FACE,CFG,CFG["cgnat_pools"],summary)
        self.assertEqual(pub["rank"][0]["classification"],"shared_aggregate_candidate")
        self.assertEqual(pub["rank"][0]["severity"],"high")

    def test_collect_keeps_private_result_outside_public_report(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import os
        end=T+timedelta(minutes=1)
        raw=dict(type="FLOW",first="2026-12-15T12:38:30",last="2026-12-15T12:39:00",
                 src4_addr="201.130.30.131",dst4_addr="198.51.100.1",proto=6,
                 src_port=15332,dst_port=443,input_snmp=181,output_snmp=175,direction=1,
                 in_bytes=2485125000,in_packets=1683456,tcp_flags="A")
        with TemporaryDirectory() as d:
            names=c.expected_names(end-timedelta(minutes=5),end+timedelta(minutes=2),CFG["zone"])
            for name in names:
                path=Path(d)/name
                path.write_text("x")
                os.utime(path,(100,100))
            private={}
            reports=live.collect(CFG,end,folder=d,now=200,snapshot=SNAP,private_reports=private,
                decoder=lambda path,*a,**k:(None,[raw] if path.name==names[0] else [],1))
            self.assertEqual(reports[0]["state"],"observed")
            self.assertEqual(private[181]["rank"][0]["src"],"100.80.7.3")
            self.assertNotIn("100.80.",json.dumps(reports))
