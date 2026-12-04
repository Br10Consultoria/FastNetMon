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
