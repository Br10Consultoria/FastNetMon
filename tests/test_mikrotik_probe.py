import unittest
from fmn_filters.mikrotik_probe import inspect,inside
class Tests(unittest.TestCase):
    def test_cgnat_and_private(self):
        self.assertTrue(inside("100.64.0.1"))
        self.assertTrue(inside("192.168.1.1"))
        self.assertFalse(inside("100.128.0.1"))
    def test_fields_no_values(self):
        s,f=inspect([{"type":"FLOW","src4_addr":"100.64.1.2","dst4_addr":"8.8.8.8","src_port":5000,"dst_port":443,"nat_src_port":6000}])
        self.assertEqual(s["private_src"],1)
        self.assertEqual(s["src_port"],1)
        self.assertEqual(f["nat_src_port"],1)
        self.assertNotIn("100.64.1.2",str((s,f)))
