import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from ipaddress import ip_network
from fmn_filters import firewall_audit as fa, scan_watch as sw
from fmn_filters.admin import snmp_inventory as si

class Tests(unittest.TestCase):
    def test_policy(self):
        rules=fa.validate([dict(port=12345,direction="out",scope="AS123",name="Teste",enabled=True)])
        row=dict(src_ip="192.0.2.1",dst_ip="198.51.100.1",dst_port=12345,input_if=1,output_if=2,records=1,first="a",last="b",network="Cliente / AS123")
        self.assertEqual(sw.findings([row],"out",rules)[0]["kind"],"firewall")
        self.assertFalse(sw.findings([row],"in",rules))
        cfg=dict(source="huawei",observation_ifindexes={"out":[2]})
        sql,params=sw.query(cfg,[(ip_network("192.0.2.0/24"),"Cliente / AS123")],datetime(2026,1,1),datetime(2026,1,1,0,10),"out",audit_ports=[12345])
        self.assertIn(12345,params)
    def test_credentials(self):
        d=si.validate(dict(name="H",address="192.0.2.1",version="2c",community="test"))
        self.assertEqual(d["community"],"test")
        with self.assertRaises(ValueError):
            si.validate(dict(name="H",address="192.0.2.1",version="2c",community="x\nconfig"))
    def test_probe(self):
        from unittest.mock import patch
        import subprocess
        d=si.validate(dict(name="H",address="192.0.2.1",version="2c",community="testsecret"))
        with patch.object(si.subprocess,"run",return_value=subprocess.CompletedProcess([],0,si.OIDS["name"]+'.175 = STRING: "Eth-Trunk2"\n',"")) as run:
            self.assertEqual(si.walk(d,probe_index=175)["175"]["name"],"Eth-Trunk2")
            self.assertNotIn("testsecret",run.call_args.args[0])
            self.assertEqual(run.call_args.args[0][0],"/usr/bin/snmpget")
    def test_binding(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            d=dict(address="192.0.2.1",version="2c")
            si.write(root/"snmp-devices.json",dict(devices={"a":d},bound="a"))
            si.write(root/"snmp-cache.json",{"a":dict(identity=["192.0.2.1","2c"],at=datetime.now(timezone.utc).isoformat(),rows={"175":{"name":"Eth-Trunk2","alias":"UPLINK"}})})
            self.assertEqual(si.bound_names(root)[175],("Eth-Trunk2","UPLINK"))
            si.write(root/"snmp-devices.json",dict(devices={"a":d},bound=""))
            self.assertFalse(si.bound_names(root))
