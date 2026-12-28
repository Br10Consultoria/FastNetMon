import unittest
from datetime import datetime,timedelta
from fmn_filters import health as h
class Cursor:
    def __init__(self,end,missing=False):
        self.end=end;self.missing=missing
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def execute(self,sql,args=()): self.sql=sql
    def fetchone(self): return self.end-timedelta(minutes=50),self.end
    def fetchall(self):
        return [(self.end-timedelta(minutes=i*10),) for i in range(6) if not (self.missing and i==2)]
class DB:
    def __init__(self,end,missing=False): self.cur=Cursor(end,missing)
    def cursor(self): return self.cur
class Tests(unittest.TestCase):
    def test_complete_and_missing(self):
        now=datetime(2026,12,4,12,9)
        end=datetime(2026,12,4,12)
        def run(args): return "LoadState=loaded\nActiveState=active\n"
        r=h.check_scan_windows(DB(end),now,run)
        self.assertEqual([x["status"] for x in r],[h.OK,h.OK])
        r=h.check_scan_windows(DB(end,True),now,run)
        self.assertEqual([x["status"] for x in r],[h.WARN,h.WARN])
    def test_stopped_and_absent(self):
        def run(args):
            return "LoadState=not-found\n" if "udp" in args[1] else "LoadState=loaded\nActiveState=inactive\n"
        r=h.check_scan_windows(None,datetime(2026,12,4,12,9),run)
        self.assertEqual(len(r),1)
        self.assertEqual(r[0]["status"],h.CRIT)

    def test_certified_grace_then_missing(self):
        end = datetime(2026, 12, 4, 16, 30)
        def run(args):
            return "LoadState=loaded\nActiveState=active\nDropInPaths=/etc/systemd/system/a.timer.d/97-certified.conf\n"
        for minute, expected in [(48, [h.OK, h.OK]), (49, [h.WARN, h.OK]), (52, [h.WARN, h.WARN])]:
            items = h.check_scan_windows(DB(end), end.replace(minute=minute), run)
            self.assertEqual([i["status"] for i in items], expected)
