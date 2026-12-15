import unittest,json
from datetime import datetime,timedelta
from unittest.mock import Mock
from fmn_filters import notify_cgnat as n
class Tests(unittest.TestCase):
    def test_only_latest_complete_high(self):
        now=datetime(2026,12,14,13,20)
        high=dict(src="192.0.2.1",protocol="udp",severity="high",peak=dict(mbps=120),peak_pps=dict(pps=1))
        observed=dict(engine="raw_v1",state="observed",rank=[high,{**high,"severity":"review"}])
        cur=Mock();cur.fetchall.return_value=[
            (now,181,json.dumps({**observed,"state":"incomplete"})),
            (now-timedelta(minutes=1),181,json.dumps(observed)),
            (now,182,json.dumps(observed))]
        r=n.candidates(cur,now)
        self.assertEqual(len(r),1);self.assertEqual(r[0][1],182)
    def test_reminder(self):
        now=datetime(2026,12,14,13,20)
        self.assertFalse(n.due((now-timedelta(minutes=1),now-timedelta(minutes=1)),now,now,30))
        self.assertTrue(n.due((now-timedelta(minutes=31),now-timedelta(minutes=31)),now,now,30))
    def test_message_includes_source_port(self):
        from fmn_filters.notify_telegram import Settings
        f=dict(src="192.0.2.1",protocol="udp",category="CGNAT",signals=["volume"],peak={"mbps":120},peak_pps={"pps":1},port_evidence=[dict(src_port=13500,dst="198.51.100.1",dst_port=80,mbps=100)])
        text=n.message(Settings("dummy",["dummy"]),datetime(2026,12,14,13,20),181,f)
        self.assertIn("13500",text);self.assertIn("198.51.100.1:80",text)

    def test_private_candidate_does_not_send_unrelated_public_port_evidence(self):
        from fmn_filters.notify_telegram import Settings
        f=dict(src="192.0.2.1",protocol="tcp",category="CGNAT",classification="private_candidate",
               signals=["sinal privado"],peak={"mbps":120},peak_pps={"pps":1},
               port_evidence=[dict(src_port=13500,dst="198.51.100.1",dst_port=80,mbps=100)])
        text=n.message(Settings("dummy",["dummy"]),datetime(2026,12,14,13,20),181,f)
        self.assertIn("painel autorizado",text)
        self.assertNotIn("13500",text)
        self.assertNotIn("198.51.100.1",text)
