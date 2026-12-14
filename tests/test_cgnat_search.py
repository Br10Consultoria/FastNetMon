import unittest
from datetime import datetime,timezone,timedelta
from zoneinfo import ZoneInfo
from fmn_filters.admin import cgnat_search as s
class Tests(unittest.TestCase):
    def test_filters_same_tuple(self):
        f,b,e=s.filters({"period":"1h","src":"201.130.30.131","sport":"13120-14127","dport":"80","proto":"udp"},ZoneInfo("America/Bahia"),datetime(2026,12,14,14,tzinfo=timezone.utc))
        sql,params=s.query(f,b,e)
        self.assertEqual(e-b,timedelta(hours=1))
        self.assertIn("j.src_port BETWEEN %s AND %s",sql)
        self.assertIn("j.dst_port BETWEEN %s AND %s",sql)
        self.assertEqual(params[-4:],(13120,14127,80,80))
        self.assertNotIn("201.130.30.131",sql)
    def test_invalid(self):
        for args in ({"sport":"65536"},{"sport":"90-10"},{"src":"x' OR 1=1"},{"period":"30d"}):
            with self.assertRaises(ValueError): s.filters(args,ZoneInfo("UTC"))
    def test_csv(self):
        self.assertIn("src_port",s.csv_text([]))
