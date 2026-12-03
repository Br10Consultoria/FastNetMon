import unittest
from datetime import datetime,timedelta
from fmn_filters import bgp_watch as b

class Tests(unittest.TestCase):
    def test_two_minutes_and_scope(self):
        t=datetime(2026,12,3,17,0)
        c=[dict(name="Cliente",asn=268341,cidrs=["45.238.170.0/23"])]
        row=(t,"45.238.171.1","udp",175,3600000,3600000000,9,50)
        rows=[row,(t+timedelta(minutes=1),*row[1:])]
        self.assertEqual(b.detect(rows,c,t)[0][:5],(268341,"Cliente","45.238.171.1","udp",175))
        self.assertFalse(b.detect(rows[:1],c,t))
        self.assertFalse(b.detect(rows,[],t))
        sql,args=b.query(dict(source="huawei",observation_ifindexes={"in":[175]}),c,t,t+timedelta(minutes=2))
        self.assertIn("netflow_direction=0",sql)
        self.assertEqual(args[2],175)
    def test_no_mixing_interfaces(self):
        t=datetime(2026,12,3,17,0)
        c=[dict(name="Cliente",asn=268341,cidrs=["45.238.170.0/23"])]
        rows=[(t,"45.238.171.1","udp",175,3600000,3600000000,9,50),(t+timedelta(minutes=1),"45.238.171.1","udp",187,3600000,3600000000,9,50)]
        self.assertFalse(b.detect(rows,c,t))

    def test_public_reputation_includes_customer_without_expanding_dnsbl(self):
        import json
        from pathlib import Path
        from unittest.mock import patch
        from fmn_filters import reputation as rep
        root=Path(__file__).resolve().parents[1]
        cfg=json.loads((root/"rules/bidir.example.json").read_text())
        profile=json.loads((root/"rules/cgnat-profiles.a10.json").read_text())
        cfg["transit_customers"]=[dict(name="Cliente teste",asn=15169,cidrs=["8.8.8.0/24"])]
        src=rep.Source("test","Teste","abuso","https://example.invalid")
        settings=dict(disabled=set(),dnsbl=False,abuseipdb_key="",heavy_every_h=6)
        with patch.object(rep,"SOURCES",(src,)),patch.object(rep,"fetch",return_value="8.8.8.8\n"):
            listed,status=rep.run(cfg,profile,settings,log=lambda x:None)
        self.assertEqual(len(listed),1)
        self.assertTrue(listed[0].extra["bgp_only"])
        self.assertEqual(listed[0].extra["bgp_customers"][0]["asn"],15169)

    def test_snmp_catalog_sync(self):
        from unittest.mock import patch, MagicMock
        from fmn_filters.admin import snmp_inventory as si
        store=MagicMock()
        with patch.object(si,"bound_names",return_value={175:("Eth-Trunk2.3240","UPL-ELETRONET-SP")}):
            self.assertEqual(si.sync_grafana(store=store),1)
        store.upsert_interface.assert_called_once_with(175,"UPL-ELETRONET-SP — Eth-Trunk2.3240")
