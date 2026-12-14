import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from fmn_filters.netmap_lookup import import_export,load_snapshot,lookup

START="2026-12-14T00:00:00Z"
END="2026-12-15T00:00:00Z"
EXPORT="""/ip firewall nat
add action=jump chain=srcnat disabled=yes jump-target=old src-address=100.80.0.0/24
add action=jump chain=srcnat jump-target=cgn src-address=100.80.5.0/24
add action=jump chain=cgn jump-target=leaf src-address=100.80.5.128/25
add action=netmap chain=leaf disabled=yes protocol=udp src-address=100.80.5.128/25 to-addresses=192.0.2.128/25 to-ports=1000-2000
add action=netmap chain=leaf protocol=udp src-address=100.80.5.128/25 to-addresses=192.0.2.128/25 to-ports=12112-13119
add action=netmap chain=leaf src-address=100.80.5.128/25 to-addresses=192.0.2.128/25
add action=netmap chain=old protocol=udp src-address=100.80.0.0/25 to-addresses=192.0.2.128/25 to-ports=12112-13119
"""
class NetmapTests(unittest.TestCase):
    def test_import_and_lookup(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"nat.rsc"
            p.write_text(EXPORT)
            obj=import_export(p,START,END)
            self.assertEqual(len(obj["rules"]),1)
            p.write_text(json.dumps(obj))
            snapshot=load_snapshot(p)
            for port in (12112,12487,13119):
                self.assertEqual(lookup(snapshot,"192.0.2.145",port,"udp",START),
                                 {"state":"candidate","candidates":["100.80.5.145"]})
            self.assertEqual(lookup(snapshot,"192.0.2.145",13120,"udp",START)["state"],"unmapped")
            self.assertEqual(lookup(snapshot,"192.0.2.145",12487,"tcp",START)["state"],"unmapped")
            self.assertEqual(lookup(snapshot,"192.0.2.145",12487,"udp",END)["state"],"outside_validity")
            obj["rules"]*=2
            p.write_text(json.dumps(obj))
            self.assertEqual(lookup(load_snapshot(p),"192.0.2.145",12487,"udp",START)["state"],"ambiguous")
    def test_conditional_netmap_rejected(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"nat.rsc"
            p.write_text(EXPORT.replace("to-ports=12112-13119","out-interface=wan to-ports=12112-13119"))
            with self.assertRaises(ValueError):
                import_export(p,START,END)

    def test_private_archive_does_not_mutate_public_report(self):
        from fmn_filters.netmap_lookup import archive_report
        import copy
        with TemporaryDirectory() as d:
            root=Path(d);p=root/"nat.rsc";p.write_text(EXPORT)
            p.write_text(json.dumps(import_export(p,START,END)))
            snapshot=load_snapshot(p)
            report=dict(state="observed",end="2026-12-14 11:05:00",interface=dict(role="post_nat",index=181),
                        rank=[dict(src="192.0.2.145",category="CGNAT compartilhado",protocol="udp",signals=["test"],
                                   port_evidence=[dict(src_port=12487,first_utc="2026-12-14T11:00:00Z",last_utc="2026-12-14T11:01:00Z")])])
            before=copy.deepcopy(report)
            self.assertEqual(archive_report(report,snapshot,root),1)
            self.assertEqual(report,before)
            f=next(root.glob("netmap-*.json"))
            self.assertEqual(f.stat().st_mode & 0o777,0o600)
            self.assertEqual(json.loads(f.read_text())["evidence"][0]["netmap_candidate"]["candidates"],["100.80.5.145"])
