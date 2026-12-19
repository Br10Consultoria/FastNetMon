"""Contrato: somente atribuicao por tupla completa e NETMAP vigente."""
import unittest
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import os
import time
from fmn_filters import cgnat_live, threat_intel as ti
from fmn_filters import threat_netmap as tn

FACE = dict(index=181,side="input_if",face=1,role="post_nat",name="CGN-IN")
BEGIN = datetime(2026,12,18,12,0)
END = BEGIN + timedelta(minutes=5)

def raw(**change):
    r=dict(type="FLOW",first="2026-12-18T12:01:00",last="2026-12-18T12:02:00",
        src4_addr="201.130.30.131",dst4_addr="45.9.9.9",proto=17,
        src_port=13500,dst_port=443,input_snmp=181,output_snmp=175,
        direction=1,in_bytes=10000,in_packets=100)
    r.update(change)
    return r

class Tests(unittest.TestCase):
    def setUp(self):
        self.idx=ti.Index()
        self.idx.add(ti.FEED_BY_NAME["feodo"],[(ti.ip_network("45.9.9.9"),0,"")])
        self.idx.build()
        first=BEGIN.replace(tzinfo=timezone.utc)
        self.versions=([first],[(first,first+timedelta(days=1),[
            (ip_network("100.80.6.0/30"),ip_network("201.130.30.128/30"),
             "udp",13000,13999)])])
        self.pools=[ip_network("201.130.30.128/25")]
    def match(self,r):
        event=cgnat_live.extract(r,BEGIN,END,FACE)
        return tn.correlate_event(event,self.idx,self.pools,self.versions,181,{"45.9.9.9"}) if event else None
    def test_exact_tuple_maps_candidate(self):
        event=self.match(raw())
        self.assertIsNotNone(event)
        self.assertEqual(event[1:7],("100.80.6.3","201.130.30.131",13500,
                                    "45.9.9.9",443,"udp"))
        self.assertEqual(event[7],"bot")
    def test_missing_port_no_attribution(self):
        r=raw();r.pop("src_port")
        self.assertIsNone(self.match(r))
    def test_wrong_face_no_attribution(self):
        self.assertIsNone(self.match(raw(direction=0)))
    def test_unmatched_port_no_attribution(self):
        self.assertIsNone(self.match(raw(src_port=8000)))
    def test_unlisted_remote_no_attribution(self):
        self.assertIsNone(self.match(raw(dst4_addr="45.9.9.8")))
    def test_stale_version_no_attribution(self):
        self.versions=([BEGIN.replace(tzinfo=timezone.utc)+timedelta(hours=1)],self.versions[1])
        self.assertIsNone(self.match(raw()))
    def test_activation_mid_flow_no_attribution(self):
        newer=BEGIN.replace(tzinfo=timezone.utc)+timedelta(minutes=1,seconds=30)
        old=self.versions[1][0]
        self.versions=([self.versions[0][0],newer],[old,old])
        self.assertIsNone(self.match(raw()))
    def test_threatfox_port_must_match_destination(self):
        specific=ti.Index()
        specific.add(ti.FEED_BY_NAME["threatfox"],[
            (ti.ip_network("45.9.9.9"),3524,"Mirai")])
        specific.build()
        first=cgnat_live.extract(raw(),BEGIN,END,FACE)
        self.assertIsNone(tn.correlate_event(first,specific,self.pools,
                                            self.versions,181,{"45.9.9.9"}))
        correct=cgnat_live.extract(raw(dst_port=3524),BEGIN,END,FACE)
        self.assertIsNotNone(tn.correlate_event(correct,specific,self.pools,
                                               self.versions,181,{"45.9.9.9"}))

    def test_independent_raw_scan_with_no_f4_hits(self):
        class Cursor:
            rowcount = 1
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, sql, params=None): pass
        class DB:
            def __init__(self): self.commits = 0
            def cursor(self): return Cursor()
            def commit(self): self.commits += 1
        db = DB()
        with TemporaryDirectory() as directory:
            name = "nfcapd.20261218120000"
            file = Path(directory) / name
            file.write_bytes(b"raw-test")
            os.utime(file,(time.time()-120,time.time()-120))
            cfg = dict(interfaces=[FACE],cgnat_pools=["201.130.30.128/25"],
                       zone="America/Bahia")
            with patch.object(tn.cg,"load",return_value=cfg), \
                 patch("fmn_filters.bidir_config.read_config",return_value={}), \
                 patch("fmn_filters.bidir_config.load_profile",return_value={}), \
                 patch.object(tn,"load_versions",return_value=self.versions), \
                 patch.object(tn.cg,"expected_names",return_value=[name]):
                result=tn.run(db,self.idx,BEGIN,END,folder=directory,
                    decoder=lambda path,now,**k:(None,[raw()],1))
        self.assertEqual(result["matched"],1)
        self.assertEqual(result["stored"],1)
        self.assertEqual(result["files"],1)
        self.assertEqual(db.commits,1)

    def test_empty_time_window_no_scan(self):
        class DB:
            def cursor(self):
                raise AssertionError("DB accessed for an empty window")
        result=tn.run(DB(),self.idx,END,END)
        self.assertEqual(result["skipped"],"empty_window")

    def test_missing_optional_cgnat_config_skips_without_database_access(self):
        class DB:
            def cursor(self):
                raise AssertionError("DB must not be used without CGNAT config")
        with patch.object(tn.cg, "load", side_effect=FileNotFoundError("/etc/orbymon/cgnat-outbound.json")):
            result = tn.run(DB(), self.idx, BEGIN, END)
        self.assertEqual(result["skipped"], "cgnat_outbound_not_configured")
        self.assertEqual(result["stored"], 0)

    def test_invalid_cgnat_config_is_not_silenced(self):
        class DB:
            pass
        with patch.object(tn.cg, "load", side_effect=ValueError("config invalida")):
            with self.assertRaisesRegex(ValueError, "config invalida"):
                tn.run(DB(), self.idx, BEGIN, END)

    def test_unreadable_cgnat_config_is_not_silenced(self):
        class DB:
            pass
        with patch.object(tn.cg, "load", side_effect=PermissionError("sem permissao")):
            with self.assertRaises(PermissionError):
                tn.run(DB(), self.idx, BEGIN, END)

    def test_exact_idempotency_key(self):
        self.assertEqual(self.match(raw())[0],self.match(raw())[0])
        self.assertNotEqual(self.match(raw())[0],self.match(raw(src_port=13501))[0])

if __name__=="__main__": unittest.main()
