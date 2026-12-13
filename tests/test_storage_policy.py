import unittest
import subprocess
from collections import namedtuple
from unittest.mock import patch
from fmn_filters import storage_policy as s
class Tests(unittest.TestCase):
    def test_pressure(self):
        u=namedtuple("U","total used free")
        g=s.GIB
        self.assertFalse(s.pressure(u(600*g,400*g,170*g)))
        self.assertTrue(s.pressure(u(600*g,470*g,100*g)))
        self.assertTrue(s.pressure(u(600*g,520*g,50*g)))
    def test_delete_bounded(self):
        with patch.object(s,"sql",return_value="5000") as query:
            self.assertEqual(s.delete_batch("orby_ip_pairs_minute","bucket_utc",7,"huawei"),5000)
            stmt=query.call_args.args[0]
            self.assertIn("source='huawei'",stmt)
            self.assertIn("INTERVAL 7 DAY",stmt)
            self.assertIn("LIMIT 5000",stmt)
            self.assertIn("FORCE INDEX (PRIMARY)",stmt)
            self.assertIn("bucket_utc=@oldest_bucket",stmt)
            self.assertIn("bucket_utc < @retention_cutoff",stmt)
            self.assertNotIn("ORDER BY",stmt.split("DELETE FROM")[1])
    def test_reject_unknown(self):
        with self.assertRaises(ValueError): s.delete_batch("orby_admin_users","bucket_utc",7)
        with self.assertRaises(ValueError): s.delete_batch("orby_ip_pairs_minute","bucket_utc",7,"bad'query")

    def test_small_batch(self):
        with patch.object(s,"sql",return_value="1000") as query:
            self.assertEqual(s.delete_batch("orby_ip_pairs_minute","bucket_utc",7,"huawei",batch=1000),1000)
            self.assertIn("LIMIT 1000",query.call_args.args[0])

    def test_manifest_index(self):
        with patch.object(s,"sql",return_value="0") as query:
            self.assertEqual(s.delete_batch("orby_flow_ingested_files","ingested_at",8),0)
            self.assertIn("FORCE INDEX (ix_flow_ingested_at)",query.call_args.args[0])
    def test_transient_retry_and_short_bucket(self):
        err=subprocess.CalledProcessError(1,["mariadb"],stderr="ERROR 1969 (70100) at line 1")
        with patch.object(s,"maintain_partitions"), patch.object(s,"sql",return_value="orby_flow_remote_5m"), patch.object(s.time,"sleep"), patch.object(s,"delete_batch",side_effect=[err,0,2,0]) as delete:
            with patch.object(s.time,"time",return_value=0):
                s.prune()
            self.assertEqual([c.kwargs["batch"] for c in delete.call_args_list],[1000,1000,250,250])
    def test_permanent_error_not_retried(self):
        self.assertFalse(s.retryable_delete(subprocess.CalledProcessError(1,["mariadb"],stderr="ERROR 1146 (42S02)")))
    def test_source_required(self):
        with self.assertRaises(ValueError):
            s.delete_batch("orby_flow_remote_5m","bucket_utc",7)
