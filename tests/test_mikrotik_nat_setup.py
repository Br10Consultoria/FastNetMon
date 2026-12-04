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
    def test_isolation_requires_denial(self):
        c=MagicMock()
        c.query.side_effect=ClickHouseError("ClickHouse 500: Code: 497. ACCESS_DENIED")
        n.denied(c,"orbyflow_nat.mikrotik_nat_observed")
        c.query.side_effect=ClickHouseError("network failure")
        with self.assertRaises(RuntimeError): n.denied(c,"orbyflow_nat.mikrotik_nat_observed")
        c.query.side_effect=None
        with self.assertRaises(RuntimeError): n.denied(c,"orbyflow_nat.mikrotik_nat_observed")
