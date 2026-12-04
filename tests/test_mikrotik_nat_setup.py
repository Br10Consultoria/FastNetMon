import unittest
from unittest.mock import MagicMock
from fmn_filters import mikrotik_nat_setup as n
from fmn_filters.clickhouse import ClickHouseError
class Tests(unittest.TestCase):
    def test_xml_is_scoped(self):
        import xml.etree.ElementTree as E
        env={k:{"ORBYMON_CH_PASSWORD":"a"*48} for k in n.ACCOUNTS}
        x=E.fromstring(n.xml_text(env))
        for user in x.find("users"):
            self.assertEqual(user.findtext("networks/ip"),"127.0.0.1")
            self.assertTrue(user.findtext("grants/query").endswith("ON orbyflow_nat.*"))
            self.assertNotIn("a"*48,E.tostring(user,encoding="unicode"))
        self.assertIsNone(x.find("users/default"))
        self.assertIn("ALTER ADD INDEX ON orbyflow_nat.mikrotik_nat_observed",x.findtext("users/orbyflow_nat_admin/grants/query[2]"))
        self.assertNotIn("ALTER ADD INDEX",n.xml_text(env,with_index=False))
    def test_isolation_requires_denial(self):
        c=MagicMock()
        c.query.side_effect=ClickHouseError("ClickHouse 500: Code: 497. ACCESS_DENIED")
        n.denied(c,"orbyflow_nat.mikrotik_nat_observed")
        c.query.side_effect=ClickHouseError("network failure")
        with self.assertRaises(RuntimeError): n.denied(c,"orbyflow_nat.mikrotik_nat_observed")
        c.query.side_effect=None
        with self.assertRaises(RuntimeError): n.denied(c,"orbyflow_nat.mikrotik_nat_observed")

    def test_file_round_trip_checks_manifest_and_match(self):
        from fmn_filters import mikrotik_nat as nat
        from unittest.mock import patch
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"nfcapd.20261204113830";path.write_bytes(b"test")
            c=MagicMock()
            row=dict(private_ip="100.64.0.1",private_port=5000,public_ip="201.130.30.172",public_port=12000,remote_ip="8.8.8.8",remote_port=443,protocol=6,first_ms=1796390000000,last_ms=1796390000000)
            c.query.side_effect=[[{"records":10,"accepted":1}],[row],[{"n":1}]]
            with patch.object(nat,"lookup",return_value={"rows":[row],"limited":False,"private_ips_in_returned_sample":["100.64.0.1"]}):
                result=nat.verify_file(c,path)
            self.assertTrue(result["lookup_match"])
            self.assertEqual(result["stored"],1)
            self.assertNotIn("100.64.0.1",str(result))
