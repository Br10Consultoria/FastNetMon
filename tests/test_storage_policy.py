import unittest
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
    def test_reject_unknown(self):
        with self.assertRaises(ValueError): s.delete_batch("orby_admin_users","bucket_utc",7)
        with self.assertRaises(ValueError): s.delete_batch("orby_ip_pairs_minute","bucket_utc",7,"bad'query")

    def test_small_batch(self):
        with patch.object(s,"sql",return_value="1000") as query:
            self.assertEqual(s.delete_batch("orby_ip_pairs_minute","bucket_utc",7,"huawei",batch=1000),1000)
            self.assertIn("LIMIT 1000",query.call_args.args[0])
