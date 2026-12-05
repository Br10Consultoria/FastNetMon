import tempfile,unittest
from pathlib import Path
from fmn_filters import mikrotik_nat_daemon as d,mikrotik_nat as n
class Tests(unittest.TestCase):
    def test_reconcile_missing_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"nfcapd.20261204143600";p.write_bytes(b"x")
            fid=n.identity(p,p.stat());state={"pending":{p.name:fid}}
            self.assertEqual(d.reconcile(state,[(0,p)],{}),{p.name:fid})
            self.assertEqual(d.reconcile(state,[],{p.name:fid}),{})
            with self.assertRaises(RuntimeError): d.reconcile(state,[],{})
            p.write_bytes(b"changed")
            with self.assertRaises(RuntimeError): d.reconcile(state,[(0,p)],{})
    def test_atomic_cursor(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"cursor.json";v=dict(version=1,pending={},from_ts=1,last_scan=2)
            d.atomic(p,v,0o600)
            self.assertEqual(d.read_cursor(p),v)
            self.assertEqual(p.stat().st_mode&0o777,0o600)

    def test_recovery_detects_missing_rotation(self):
        import os,time
        now=time.time()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            names=["nfcapd.20261204143600","nfcapd.20261204143630","nfcapd.20261204143700"]
            for name,age in zip(names,(180,150,120)):
                p=root/name;p.write_bytes(b"x");os.utime(p,(now-age,now-age))
            m=(root/names[0]).stat().st_mtime
            completed={names[0]:n.identity(root/names[0],(root/names[0]).stat())}
            self.assertEqual(d.recovery_inventory(root,names[0],completed,now,m),(3,"20261204143700"))
            (root/names[1]).unlink()
            with self.assertRaisesRegex(RuntimeError,"Lacunas"): d.recovery_inventory(root,names[0],completed,now,m)
            completed[names[1]]="manifest-id"
            self.assertEqual(d.recovery_inventory(root,names[0],completed,now,m)[0],2)
    def test_recovery_rotation_names(self):
        for name in ("nfcapd.20261204143615","nfcapd.202612041436","nfcapd.20261204149900"):
            with self.assertRaises(ValueError): d.file_slot(name)
    def test_recent_cutover_records_gap_and_keeps_new_files(self):
        import os,time
        now=time.time()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            names=["nfcapd.20261204202700","nfcapd.20261204210900","nfcapd.20261204210930"]
            for name,age in zip(names,(2600,120,90)):
                p=root/name;p.write_bytes(b"x");os.utime(p,(now-age,now-age))
            old=dict(version=1,from_ts=now-2800,last_scan=now-2600,pending={names[0]:n.identity(root/names[0],(root/names[0]).stat())})
            state,gap=d.recent_state(old,{},root,now)
            self.assertEqual(set(state["pending"]),set(names[1:]))
            self.assertEqual(gap["raw_unimported_count"],1)
            self.assertEqual(gap["abandoned_pending"],[names[0]])
            self.assertEqual(old["pending"].keys(),{names[0]})
