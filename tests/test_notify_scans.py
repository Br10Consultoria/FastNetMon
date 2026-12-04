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

    def test_per_chat_success_persisted_and_failed_not_marked(self):
        from unittest.mock import patch
        now=datetime(2026,12,4,12)
        class Cursor:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def execute(self,sql,args=()):
                self.sql=sql
                if sql.startswith("INSERT INTO orby_scan_notify_state"): writes.append(args)
            def fetchone(self):
                return (1,) if "LOCK(" in self.sql else None
            def fetchall(self):
                return [(now,"horizontal",5,1,8,'{"networks":["Cliente"]}')]
        class DB:
            def cursor(self): return Cursor()
            def commit(self): pass
            def rollback(self): pass
        class Sender:
            def __init__(self,token,chats): self.chat=chats[0]
            def send(self,text):
                if self.chat=="2": raise RuntimeError("offline")
        writes=[]
        k=("tcp","horizontal","192.0.2.1","out","9200")
        with patch.object(n,"candidates",return_value=[(now,k)]):
            with self.assertRaises(RuntimeError):
                n.process(DB(),Settings("dummy",["1","2"]),[],60,now,factory=Sender)
        self.assertEqual(len(writes),1)
        self.assertEqual(writes[0][0],n.digest("dummy","1"))
