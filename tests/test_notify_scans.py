import unittest
from datetime import datetime,timedelta
from fmn_filters import notify_scans as n
from fmn_filters.notify_telegram import Settings,Formatter
class Tests(unittest.TestCase):
    def test_opt_in(self):
        self.assertEqual(n.flags({}),([],60))
        self.assertEqual(n.flags({"ORBYMON_NOTIFY_SCAN_UDP":"1"})[0],[("udp",("horizontal","vertical"))])
    def test_cooldown_and_new_bucket(self):
        now=datetime(2026,12,4,12)
        self.assertTrue(n.due(None,now,now,60))
        self.assertFalse(n.due((now,now-timedelta(hours=2)),now,now,60))
        self.assertFalse(n.due((now-timedelta(minutes=10),now-timedelta(minutes=30)),now,now,60))
        self.assertTrue(n.due((now-timedelta(minutes=10),now-timedelta(hours=2)),now,now,60))
    def test_message_passive(self):
        now=datetime(2026,12,4,12)
        s=n.message(Formatter(Settings("dummy",[])),"tcp","horizontal","192.0.2.1","out","9200",[(now,"horizontal",5,1,8,'{"networks":["Cliente <teste>"]}')])
        self.assertIn("Cliente &lt;teste&gt;",s)
        self.assertIn("Não confirma ataque",s)
        self.assertIn("Nenhum bloqueio",s)
    def test_protocol_separation(self):
        self.assertNotEqual(n.digest("tcp","horizontal","192.0.2.1","out","161"),n.digest("udp","horizontal","192.0.2.1","out","161"))
