import os,time,unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock
from fmn_filters import mikrotik_nat_batch as b
from fmn_filters import mikrotik_nat as n
class Tests(unittest.TestCase):
    def test_select_four_newest_and_exclude_completed(self):
        now=time.time()
        with TemporaryDirectory() as tmp:
            paths=[]
            for i in range(7):
                p=Path(tmp)/("nfcapd.202612041100%02d"%i);p.write_bytes(b"test")
                os.utime(p,(now-100-i*30,now-100-i*30));paths.append(p)
            done={paths[0].name:n.identity(paths[0],paths[0].stat())}
            selected,pending,oversized=b.choose(tmp,done,now)
            self.assertEqual(selected,list(reversed(paths[1:5])))
            self.assertEqual(pending,6)
            self.assertEqual(oversized,0)
            paths[0].write_bytes(b"changed")
            os.utime(paths[0],(now-100,now-100))
            with self.assertRaises(RuntimeError): b.choose(tmp,done,now)
    def test_manifest_completeness(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"nfcapd.20261204110000";p.write_bytes(b"test")
            c=MagicMock()
            c.query.return_value=[dict(file_name=p.name,file_id=n.identity(p,p.stat()),records=2,accepted=1)]
            self.assertIn(p.name,b.manifests(c,[p]))
            c.query.return_value=[]
            with self.assertRaises(RuntimeError): b.manifests(c,[p])
    def test_storage_failure_explicit(self):
        c=MagicMock();c.query.side_effect=RuntimeError()
        self.assertIsNone(b.storage(c))
    def test_worker_reports_error_tail_and_redacts_password(self):
        from unittest.mock import patch
        import sys
        real=b.subprocess.Popen
        with patch.object(b.subprocess,"Popen",side_effect=lambda cmd,**kw: real([sys.executable,"-c","import sys; print('secret',file=sys.stderr);sys.exit(1)"],**kw)):
            result=b.run_one(Path("nfcapd.20261204202700"),dict(os.environ,ORBYMON_CH_PASSWORD="secret"))
        self.assertEqual(result["exit_code"],1)
        self.assertIn("[redacted]",result["stderr_tail"])
        self.assertNotIn("secret",result["stderr_tail"])
