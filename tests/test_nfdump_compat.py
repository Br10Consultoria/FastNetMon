"""Regressão offline do leitor, sem coleta ou notificações."""
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fmn_filters import attack_analysis as attack, flow_query as fq
from fmn_filters import nfdump_compat as compat, partner_cgnat_evidence as partner
from fmn_filters import query_result_cache as cache
from fmn_filters.ingest_nfcapd import decode_file

FIXTURE = Path(__file__).parent / "fixtures/nfcapd.20261101120000"
START = datetime(2026, 11, 1, 13, 54, 29)
END = START.replace(second=32)


class CompatibilityTests(unittest.TestCase):
    def test_new_window_preserves_expression(self):
        with patch.object(compat, "version", return_value=(1, 8, 1)):
            flags, expr = compat.flow_window("reader", START, END, "proto tcp or proto udp")
        self.assertEqual(flags, [])
        self.assertEqual(expr, "(proto tcp or proto udp) and first seen > 2026-11-01T13:54:29 "
                               "and last seen < 2026-11-01T13:54:32")

    def test_reader_replacement_invalidates_both_caches(self):
        with tempfile.TemporaryDirectory() as d, patch.object(cache, "SOURCE", d + "/"):
            target = Path(d) / "target"
            link = Path(d) / "reader"
            link.symlink_to(target)
            flow = Path(d) / FIXTURE.name
            flow.touch()
            os.utime(flow, (1, 1))
            args = ["-R", f"{flow}:{flow.name}", "-o", "csv", "-s", "proto/bytes", "-n", "0", "any"]
            keys = []
            for version in ("1.7.11", "1.8.1"):
                replacement = Path(d) / "replacement"
                replacement.write_text(version)
                replacement.replace(target)
                with patch.object(compat.subprocess, "run") as probe:
                    probe.return_value.stdout = f"Version: {version}"
                    probe.return_value.stderr = ""
                    self.assertEqual(compat.version(link), tuple(map(int, version.split("."))))
                keys.append(cache.key(args, str(link), {}))
            self.assertNotIn(None, keys)
            self.assertNotEqual(*keys)


@unittest.skipUnless(os.path.isfile(fq.NFDUMP), "requer leitor nfdump")
class ReaderTests(unittest.TestCase):
    def setUp(self):
        if compat.version(fq.NFDUMP) < (1, 7, 5):
            self.skipTest("JSON de bytes incorreto no leitor legado")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.file = self.folder / FIXTURE.name
        shutil.copyfile(FIXTURE, self.file)
        self.now = END.replace(tzinfo=timezone.utc).timestamp()
        os.utime(self.file, (self.now, self.now))

    def check_records(self, source, copies):
        raw = json.loads(fq._run(source + ["-o", "json"], 10))
        csv = fq._run(source + ["-o", fq.record_output()], 10)
        self.assertEqual(len(raw), 90 * copies)
        self.assertTrue(csv.startswith("firstSeen,lastSeen,duration,"))
        self.assertEqual(len(csv.splitlines()), len(raw) + 1)
        rows, _ = fq._csv_blocks(csv)
        self.assertEqual(Counter((r["sa"], r["da"], int(r["sp"]), int(r["dp"]),
                                  int(r["pr"]), int(r["ipkt"]), int(r["ibyt"])) for r in rows),
                         Counter((r["src4_addr"], r["dst4_addr"], r["src_port"], r["dst_port"],
                                  r["proto"], r["in_packets"], r["in_bytes"]) for r in raw))
        self.assertEqual(sum(r["in_packets"] for r in raw), 21249 * copies)
        self.assertEqual(sum(r["in_bytes"] for r in raw), 29423940 * copies)
        stats = fq._run(source + ["-o", "csv", "-s", "dstport/bytes", "-n", "0", "any"], 10)
        self.assertEqual({int(r["val"]): tuple(int(r[k]) for k in ("fl", "pkt", "byt"))
                          for r in fq._csv_blocks(stats)[0]},
                         {p: tuple(n * copies for n in counts) for p, counts in
                          [(0, (42, 21000, 29400000)), (40000, (15, 150, 18000)), (22, (33, 99, 5940))]})
        syn = fq.total_summary(source, "proto tcp and flags S and not flags A", 10)
        self.assertEqual([int(syn[k]) for k in ("flows", "packets", "bytes")],
                         [33 * copies, 99 * copies, 5940 * copies])

    def test_historical(self):
        self.check_records(["-r", str(self.file)], 1)
        self.assertEqual(decode_file(self.file, self.now)[2], 90)

    def test_mixed_v2_and_v3(self):
        if compat.version(fq.NFDUMP) < (1, 8, 0):
            self.skipTest("V3 requer leitor 1.8")
        new = self.folder / "nfcapd.20261101120030"
        fq._run(["-r", str(self.file), "-z=lz4", "-w", str(new)], 10)
        self.assertEqual(decode_file(new, self.now)[2], 90)
        self.check_records(["-R", f"{self.file}:{new.name}"], 2)

    def test_attack_fields_and_cgnat_boundaries(self):
        text = attack.nfdump([self.file.name], self.folder, "proto tcp", ["-o", "csv", "-c", "100"])
        stats = attack.stats_of(attack.csv_rows(text), "out")
        self.assertEqual(stats["flows"], 33)
        self.assertEqual(stats["flags"]["syn"], 99)
        self.assertEqual(stats["bytes"], 5940)
        options = dict(ip="45.238.170.71", direction="out", protocol="tcp", start=START,
                       end=END, public_port=None, remote_ip=None, remote_port=22)
        ports = partner.report(dict(options, mode="ports"), self.folder)["rows"]
        flows = partner.report(dict(options, mode="flows"), self.folder)["rows"]
        self.assertEqual(len(flows), 10)
        self.assertEqual(sum(r["Bytes estimados"] for r in ports), 1800)
        self.assertEqual(Counter(r["Porta pública"] for r in flows),
                         {r["Porta pública"]: r["Registros de fluxo"] for r in ports})
