import unittest
from datetime import datetime,timezone,timedelta
from unittest.mock import MagicMock,patch
from fmn_filters.admin import nat_view as v
class Tests(unittest.TestCase):
    def test_permission(self):
        e={"ORBYMON_NAT_ALLOWED_UIDS":"2,4"}
        self.assertFalse(v.permitted(dict(id=1,totp_enabled=1),e))
        self.assertFalse(v.permitted(dict(id=2,totp_enabled=0),e))
        self.assertTrue(v.permitted(dict(id=2,totp_enabled=1),e))
        self.assertFalse(v.permitted(dict(id=2,totp_enabled=1,disabled=1),e))
    def test_private_query(self):
        c=MagicMock();c.query.return_value=[]
        now=datetime.now(timezone.utc)
        r=v.private_history(c,"100.80.5.9",now-timedelta(minutes=15),now,6)
        self.assertFalse(r["limited"])
        sql,args=c.query.call_args.args[:2]
        self.assertIn("FINAL",sql)
        self.assertIn("mikrotik_nat_files",sql)
        self.assertEqual(args["ip"],"100.80.5.9")
        with self.assertRaises(ValueError): v.private_history(c,"100.80.5.9",now-timedelta(hours=2),now,6)
    def test_time_and_public_query(self):
        now=datetime.now(timezone.utc)
        with self.assertRaises(ValueError): v.parse_time("2026-12-04T14:30:00")
        f=dict(mode="public",ip="201.130.30.172",public_port="12907",protocol="tcp",start=now.isoformat(),remote="",remote_port="")
        with patch.object(v.nat,"lookup",return_value=dict(rows=[],limited=False)) as lookup:
            v.search(MagicMock(),f,now)
            self.assertEqual(lookup.call_args.args[2:4],(12907,6))
