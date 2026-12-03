"""Analise avancada: filtro nfdump com atalhos do provedor sobre arquivos nfcapd reais (fixture)."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest

from fmn_filters import flow_query as fq
from fmn_filters.bidir_config import build_scopes

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "nfcapd.20261101120000"
CFG = json.loads((ROOT / "rules" / "bidir.example.json").read_text())
PROFILE = json.loads((ROOT / "rules" / "cgnat-profiles.a10.json").read_text())
HAVE_NFDUMP = os.path.exists(fq.NFDUMP)


def flow_dir(tmp):
    d = Path(tmp) / "huawei"
    d.mkdir(parents=True)
    shutil.copy(FIXTURE, d / FIXTURE.name)
    now = time.time() - 60
    os.utime(d / FIXTURE.name, (now, now))
    (d / "nfcapd.current.1234").write_text("x")        # arquivo em gravacao: ignorado
    return d


class CSVCompatibilityTests(unittest.TestCase):
    def test_new_protocol_summary(self):
        raw = ("ts,te,td,pr,val,fl,flP,pkt,pktP,byt,bytP,pps,bps,bpp\n"
               "2026-11-01 13:54:29,2026-11-01 13:54:32,3.000,UDP,17,57,63.3,21150,99.5,29418000,100.0,7050,78448000,1390\n"
               "2026-11-01 13:54:29,2026-11-01 13:54:32,3.000,TCP,6,33,36.7,99,0.5,5940,0.0,33,15840,60\n")
        self.assertEqual(fq.protocol_summary(raw), {"flows": "90", "bytes": "29423940", "packets": "21249",
                                                     "avg_bps": "78463840", "avg_pps": "7083", "avg_bpp": "1384"})
        self.assertEqual(fq.protocol_summary(raw.splitlines()[0]), {"flows": "0", "bytes": "0", "packets": "0",
                                                                    "avg_bps": "0", "avg_pps": "0", "avg_bpp": "0"})
        with self.assertRaises(fq.QueryError):
            fq.protocol_summary("unexpected,format\n1,2\n")

    def test_legacy_summary(self):
        raw = "Summary\nflows,bytes,packets,avg_bps,avg_pps,avg_bpp\n90,29423940,21249,78463840,7083,1384\n"
        self.assertEqual(fq.protocol_summary(raw)["bytes"], "29423940")

    def test_new_pair_fields(self):
        raw = ("firstSeen,duration,srcAddr,dstAddr,packets,bytes,bps,bpp,flows\n"
               "2026-11-01 13:54:29.500,1.750,203.0.113.159,45.238.170.70,1000,1400000,6400000,1400,2\n")
        rows, summary = fq._csv_blocks(raw)
        self.assertEqual(rows[0]["sa"], "203.0.113.159")
        self.assertEqual(rows[0]["da"], "45.238.170.70")
        self.assertEqual(rows[0]["ibyt"], "1400000")
        self.assertEqual(rows[0]["ipkt"], "1000")
        self.assertEqual(rows[0]["te"], "2026-11-01 13:54:31.250")
        self.assertNotIn("sp", rows[0])
        self.assertFalse(summary)

    def test_new_record_fields(self):
        raw = ("firstSeen,lastSeen,duration,srcAddr,dstAddr,srcPort,dstPort,proto,flags,srcTos,inPackets,inBytes,input,output,srcAS,dstAS\n"
               "2026-11-01 13:54:29.000,2026-11-01 13:54:30.000,1.000,203.0.113.159,45.238.170.70,11089,0,17,........,0,500,700000,334,0,64512,15169\n")
        rows, summary = fq._csv_blocks(raw)
        self.assertEqual(rows[0]["in"], "334")
        self.assertEqual(rows[0]["ibyt"], "700000")
        self.assertEqual(rows[0]["sa"], "203.0.113.159")
        self.assertEqual(fq.proto_name(rows[0]["pr"]), "udp")
        self.assertFalse(summary)


class ExpandTests(unittest.TestCase):
    def setUp(self):
        self.t = fq.macros(CFG, PROFILE)

    def test_macros(self):
        self.assertEqual(fq.expand("@dst_rede and proto udp", self.t),
                         "(dst net 45.238.170.0/23 or dst net 187.87.201.0/24 or dst net 2804:4fa8::/32) and proto udp")
        self.assertIn("src net 45.238.170.64/26", fq.expand("@src_pools", self.t))
        self.assertEqual(fq.expand("proto icmpv6", self.t), "proto 58")

    def test_rejects(self):
        for bad in ("", "any; reboot", "any `id`", "any $(id)", "a\nb", "x" * 5000, "@nada"):
            with self.assertRaises(fq.QueryError):
                fq.expand(bad, self.t)


@unittest.skipUnless(HAVE_NFDUMP, "nfdump ausente")
class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.dir = flow_dir(self.tmp)
        self.t = fq.macros(CFG, PROFILE)
        self.end = datetime.now(timezone.utc).replace(tzinfo=None)
        self.start = self.end - timedelta(minutes=30)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def q(self, expr, mode="dstip", order="bytes", limit=10, **kw):
        return fq.run(expr, kw.get("start", self.start), kw.get("end", self.end), mode, order, limit,
                      self.dir, self.t, lock_path=os.path.join(self.tmp, "lock"))

    def test_top_destinations_with_macro_and_tags(self):
        r = self.q("@dst_rede")
        fq.annotate(r, build_scopes(CFG, PROFILE), {334: "Vlanif2511"})
        self.assertEqual(r.files, 1)
        self.assertEqual(r.rows[0]["IP de destino"], "45.238.170.70")
        self.assertEqual(r.rows[0]["_tags"]["IP de destino"], "pool NAT-POOL-08")
        self.assertGreater(float(r.summary["bytes"]), 0)
        self.assertEqual(len(r.series), 1)
        self.assertTrue(fq.svg_series(r.series * 3).startswith("<svg"))

    def test_outbound_ssh_syn_from_pools(self):
        r = self.q("@src_pools and proto tcp and dst port 22 and flags S and not flags AFRPU", mode="srcip")
        self.assertEqual([x["IP de origem"] for x in r.rows], ["45.238.170.71"])

    def test_flows_and_interfaces(self):
        r = self.q("proto udp and dst port 0", mode="flows", limit=3)
        fq.annotate(r, None, {334: "Vlanif2511"})
        self.assertEqual(len(r.rows), 3)
        self.assertEqual(r.rows[0]["Proto"], "udp")
        self.assertEqual(r.rows[0]["_tags"]["Entrada"], "Vlanif2511")
        r = self.q("any", mode="inif")
        self.assertIn("334", [x["Interface de entrada"] for x in r.rows])

    def test_flows_are_the_largest_not_the_first(self):
        r = self.q("any", mode="flows", limit=3)
        self.assertEqual([x["Bytes"] for x in r.rows], [700000.0] * 3)         # -c pegava os 3 primeiros (o 3o com 180 B)
        self.assertIn("ToS", r.columns)
        self.assertEqual(r.rows[0]["bytes/pacote"], 1400)

    def test_pairs_and_geo_and_nat_tags(self):
        r = self.q("any", mode="pair", limit=4)
        self.assertEqual(r.columns[:2], ["Origem", "Destino"])
        self.assertEqual(r.rows[0]["Bytes"], 1400000.0)
        self.assertEqual(r.rows[0]["Pacotes"], 1000.0)
        self.assertTrue(r.rows[0]["Fim"])
        self.assertGreaterEqual(r.rows[0]["Fim"], r.rows[0]["Início"])
        self.assertEqual(r.summary["bytes"], self.q("any", mode="proto", limit=1).summary["bytes"])

        class Geo:
            def lookup(self, ip):
                return {"asn": 64500, "asn_name": "EXEMPLO", "country": "US"} if ip.startswith("203.") else {}

        asked = []

        def nat(keys):
            asked.extend(keys)
            return [["100.64.65.10", 40001] for _ in keys]

        fq.annotate(r, build_scopes(CFG, PROFILE), geo=Geo(), nat=nat)
        self.assertEqual(r.rows[0]["_tags"]["Origem"], "AS64500 EXEMPLO · US")
        self.assertEqual(r.rows[0]["_tags"]["Destino"], "pool NAT-POOL-08")       # pares: sem porta, sem NAT
        self.assertEqual(asked, [])
        f = self.q("dst net 45.238.170.64/26", mode="flows", limit=2)
        fq.annotate(f, build_scopes(CFG, PROFILE), geo=Geo(), nat=nat)
        self.assertIn("→ assinante 100.64.65.10", f.rows[0]["_tags"]["Destino"])
        self.assertEqual(asked[0][:3], [f.rows[0]["Destino"], int(f.rows[0]["Porta dest."]), "udp"])
        g = self.q("dst net 45.238.170.64/26", mode="flows", limit=2)
        fq.annotate(g, build_scopes(CFG, PROFILE), nat=lambda keys: 1 / 0)
        self.assertTrue(g.notes)

    def test_errors(self):
        with self.assertRaises(fq.QueryError) as ctx:
            self.q("dst ip 1.2.3")
        self.assertIn("nfdump", str(ctx.exception))
        with self.assertRaises(fq.QueryError):
            self.q("any", start=self.end - timedelta(hours=30))
        with self.assertRaises(fq.QueryError):
            self.q("any", mode="flows", start=self.end - timedelta(hours=7))
        r = self.q("any", start=self.end - timedelta(days=3), end=self.end - timedelta(days=2, hours=12))
        self.assertTrue(r.notes)                       # sem arquivos no periodo

    def test_lock_blocks_concurrent_query(self):
        import fcntl
        with open(os.path.join(self.tmp, "lock"), "a") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            with self.assertRaises(fq.QueryError):
                self.q("any")

    def test_builtin_filters_are_valid(self):
        import re
        sql = (ROOT / "sql" / "saved_filters.sql").read_text()
        exprs = re.findall(r"^\('[^']+','([^']+)'", sql, re.M)
        self.assertGreaterEqual(len(exprs), 15)
        for expr in exprs:
            self.q(expr, mode="proto", limit=1)     # nfdump aceita a sintaxe (levanta QueryError se nao)


if __name__ == "__main__":
    unittest.main()
