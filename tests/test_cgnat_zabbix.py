import unittest
from fmn_filters.admin import cgnat_zabbix as z

CFG={"url":"https://zabbix.example/api_jsonrpc.php","token_file":"/etc/orbymon/zabbix.token",
     "items":{"cpu_pct":"123","connections":"456"}}

class ZabbixTests(unittest.TestCase):
    def test_explicit_ids_and_https(self):
        self.assertEqual(z.validate(CFG),CFG)
        for bad in ({**CFG,"url":"http://zabbix.example/api_jsonrpc.php"},
                    {**CFG,"items":{"cpu_pct":"123","connections":"123"}},
                    {**CFG,"items":{"cpu_pct":"abc"}}):
            with self.assertRaises(ValueError): z.validate(bad)

    def test_stale_and_invalid_not_zero(self):
        rows=[dict(itemid="123",lastclock="990",lastvalue="95",status="0",state="0"),
              dict(itemid="456",lastclock="700",lastvalue="12345",status="0",state="0")]
        result=z.sample(CFG,rows,1000)["metrics"]
        self.assertEqual(result["cpu_pct"]["value"],95)
        self.assertEqual(result["connections"],{"state":"unavailable"})
        rows[0]["lastvalue"]="nan"
        self.assertEqual(z.sample(CFG,rows,1000)["metrics"]["cpu_pct"],{"state":"unavailable"})
