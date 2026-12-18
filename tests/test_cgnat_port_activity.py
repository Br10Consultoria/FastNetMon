"""Observacao de portas Huawei/NETMAP e avisos (nao sessao NAT ativa)."""
import unittest
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network
from fmn_filters import cgnat_port_activity as activity
from fmn_filters import notify_cgnat_ports as notify
from fmn_filters.notify_telegram import Settings

T = datetime(2026, 12, 18, 15, 0)
SNAP = (T.replace(tzinfo=timezone.utc),
        (T + timedelta(days=1)).replace(tzinfo=timezone.utc),
        [(IPv4Network("100.80.6.0/25"),IPv4Network("201.130.30.128/25"),
          "tcp",13000,13999),
         (IPv4Network("100.80.6.0/25"),IPv4Network("201.130.30.128/25"),
          "tcp",14000,14099)])
ROW = ("100.80.6.3", "201.130.30.131", "tcp", 900, 1100, 81.82, 2100, T)


class PortActivityTests(unittest.TestCase):
    def test_distinct_not_sessions_and_capacity_union(self):
        c = activity.Collector(SNAP)
        for port in (13000,13000,13001,14099):
            c.add("100.80.6.3","201.130.30.131","tcp",port)
        result = c.summarize()
        self.assertFalse(result["capped"])
        self.assertEqual(len(result["rows"]),1)
        row = result["rows"][0]
        self.assertEqual(row["private_ip"],"100.80.6.3")
        self.assertEqual(row["distinct_ports"],3)
        self.assertEqual(row["allocated_ports"],1100)
        self.assertEqual(row["flow_records"],4)
        self.assertEqual(row["observed_pct"],0.27)

    def test_capacity_only_for_matching_private_and_protocol(self):
        c = activity.Collector(SNAP)
        self.assertEqual(c.capacity("100.80.6.3","201.130.30.131","udp"),0)
        self.assertEqual(c.capacity("100.80.6.5","201.130.30.131","tcp"),0)

    def test_overflow_refuses_partial_window(self):
        c = activity.Collector(SNAP)
        c.total=activity.MAX_UNIQUE_PORTS
        c.add("100.80.6.3","201.130.30.131","tcp",13001)
        self.assertTrue(c.summarize()["capped"])
        self.assertEqual(c.summarize()["rows"],[])

    def test_no_group_from_invalid_protocol_or_port(self):
        c = activity.Collector(SNAP)
        c.add("100.80.6.3","201.130.30.131","icmp",13002)
        c.add("100.80.6.3","201.130.30.131","tcp",0)
        self.assertEqual(c.summarize()["rows"],[])


class FakeCursor:
    def __init__(self, db):
        self.db=db
        self.sql=""
        self.args=()
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def execute(self, sql, args=()):
        self.sql=sql
        self.args=args
        if sql.startswith("INSERT INTO orby_cgnat_port_notify_state"):
            self.db.sent[(args[0],args[1])] = (args[2],args[3])
    def fetchall(self): return self.db.rows
    def fetchone(self):
        if "GET_LOCK" in self.sql or "RELEASE_LOCK" in self.sql:return (1,)
        if "SELECT last_bucket" in self.sql:return self.db.sent.get(tuple(self.args))
        return None


class FakeDB:
    def __init__(self, rows):
        self.rows=rows
        self.sent={}
        self.commits=0
    def cursor(self):return FakeCursor(self)
    def commit(self):self.commits+=1


class PortNotifyTests(unittest.TestCase):
    def setUp(self):
        self.db=FakeDB([ROW])
        self.settings=Settings("123:token",["-100chat"],tz="America/Bahia")
        self.messages=[]
        out=self.messages
        class Sender:
            def __init__(self,token,chats): pass
            def send(self,text):out.append(text)
        self.sender=Sender

    def test_report_is_not_natsessions(self):
        text=notify.message(self.settings,ROW)
        self.assertIn("NÃO mede traduções NAT simultaneamente",text)
        self.assertIn("100.80.6.3",text)

    def test_fresh_and_thresholds(self):
        cur=self.db.cursor()
        self.assertEqual(notify.candidates(cur,T+timedelta(minutes=1)),[ROW])
        self.assertIn("observed_pct >=",cur.sql)
        self.assertIn(80,cur.args)

    def test_send_and_reminder(self):
        self.assertEqual(notify.process(self.db,self.settings,T+timedelta(minutes=1),
                                        factory=self.sender),1)
        self.assertEqual(notify.process(self.db,self.settings,T+timedelta(minutes=2),
                                        factory=self.sender),0)
        self.assertEqual(len(self.messages),1)

    def test_dry_run_never_notifies_or_marks_state(self):
        self.assertEqual(notify.process(self.db,self.settings,T+timedelta(minutes=1),
                                        dry_run=True,factory=self.sender),1)
        self.assertFalse(self.db.sent)
        self.assertFalse(self.messages)


if __name__=="__main__": unittest.main()
