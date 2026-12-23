"""Calibracao experimental de saida: blocos exatos, NAT e nao envio."""
import json
import unittest
from datetime import datetime, timedelta
from unittest import mock

from fmn_filters import soc_outbound_calibration as soc

END = datetime(2026, 12, 23, 11)
BUCKETS = [END - timedelta(hours=18), END - timedelta(hours=12),
           END - timedelta(hours=6), END]


class Cur:
    def __init__(self, candidates=(), windows=None, end=END):
        self.candidates = list(candidates)
        self.windows = (windows if windows is not None else
                        [(t, "complete", 6) for t in BUCKETS])
        self.end = end
        self.rows = []
        self.sql = []
        self.scan_windows = [(datetime(2026, 12, 23, 4),),
                             (datetime(2026, 12, 23, 4, 10),)]
        self.scan_findings = [
            (datetime(2026, 12, 23, 4), "45.238.171.121", "horizontal", "22")
        ]

    def execute(self, sql, args=()):
        self.sql.append((sql, args))
        if "MAX(bucket_end)" in sql:
            self.rows = [(self.end,)]
        elif "orby_behavior_long_windows" in sql:
            self.rows = list(self.windows)
        elif "orby_behavior_long_findings" in sql:
            self.rows = ([r for r in self.candidates if r[5] == args[-2]]
                         if " AND ip=%s" in sql else list(self.candidates))
        elif "orby_scan_windows" in sql:
            self.rows = list(self.scan_windows)
        elif "orby_scan_findings" in sql:
            self.rows = ([r for r in self.scan_findings if r[1] == args[-2]]
                         if " AND src_ip=%s" in sql else list(self.scan_findings))
        else:
            raise AssertionError("SELECT inesperado: " + sql)

    def fetchall(self):
        return list(self.rows)


def candidate(end, ip, port, peers=40, network="Rede propria"):
    detail = json.dumps({"active_hours": 5, "hourly_qualified": 2,
                         "low_volume": False})
    return (end, "tcp", "out", "persistent", network, ip, port,
            peers, 15, 70, detail)


def row(src, dest, port, sliceid, count=1, direction="out", proto="tcp",
        network="Rede propria"):
    return [proto, direction, network, src, dest, port, sliceid, count]


class Scope:
    def classification_origin(self, ip):
        if ip.endswith(".121"):
            return "cgnat_pool"
        return "protected_fallback"


def data():
    candidates = [
        candidate(BUCKETS[2], "45.238.171.121", 22),
        candidate(BUCKETS[2], "45.238.171.121", 23),
        candidate(BUCKETS[3], "45.238.171.121", 22),
        candidate(BUCKETS[3], "45.238.171.120", 9200),
    ]
    snapshots = [
        [],
        [],
        [
            row("45.238.171.121", "203.0.113.9", 22, 1000),
            row("45.238.171.121", "203.0.113.9", 23, 1000),
            row("45.238.171.121", "203.0.113.10", 993, 1000),
            row("45.238.171.121", "203.0.113.11", 22, 1001),
        ],
        [
            row("45.238.171.121", "203.0.113.20", 22, 2000),
            row("45.238.171.120", "203.0.113.30", 9200, 2000),
            row("45.238.171.120", "203.0.113.31", 9200, 2001),
            row("45.238.171.120", "203.0.113.32", 9200, 2001),
            row("45.238.171.120", "203.0.113.40", 9200, 2002,
                direction="in"),
        ],
    ]
    return candidates, snapshots


class TestOutboundCalibration(unittest.TestCase):
    def run_report(self, ip=None):
        candidates, snapshots = data()
        cur = Cur(candidates)
        side_effect = [
            ("complete", 6, rows, (5, 12), "")
            for rows in snapshots
        ]
        with mock.patch.object(soc.history, "load", side_effect=side_effect) as load:
            report = soc.audit(cur, END, ip_filter=ip, classifier=Scope())
        self.assertEqual(load.call_count, 4)
        return report, cur

    def test_quatro_blocos_sem_sobreposicao_e_destino_multiporta(self):
        report, cur = self.run_report()
        self.assertEqual(report["blocks_complete"], 4)
        self.assertEqual(report["start_utc"], END - timedelta(hours=24))
        self.assertEqual(report["preselected_outbound"], 4)
        self.assertEqual(report["signature_count"], 3)
        self.assertEqual(report["source_count"], 2)
        self.assertEqual(report["snapshot_rows_checked"], 9)
        self.assertEqual(report["scan_windows_observed"], 2)
        self.assertEqual(report["scan_windows_expected"], 144)
        self.assertEqual(report["scan_findings_observed"], 1)
        ip121 = next(r for r in report["sources"] if r["ip"].endswith(".121"))
        self.assertEqual(ip121["scope"], "pool CGNAT configurado")
        self.assertEqual(ip121["candidate_blocks"], 2)
        self.assertEqual(ip121["candidate_ports"], [22, 23])
        self.assertEqual(ip121["snapshot_ports"], [22, 23, 993])
        self.assertEqual(ip121["observed_slices"], 3)
        self.assertEqual(ip121["multiport_slices"], 1)
        self.assertEqual(ip121["same_target_multiport_slices"], 1)
        self.assertEqual(ip121["different_destinations"], 4)
        self.assertEqual(ip121["max_qualified_hours"], 2)
        self.assertEqual(ip121["scan_tcp_findings"], 1)
        self.assertEqual(ip121["scan_tcp_kinds"], ["horizontal"])
        self.assertEqual(ip121["scan_tcp_window_count"], 1)
        ip120 = next(r for r in report["sources"] if r["ip"].endswith(".120"))
        self.assertEqual(ip120["observed_slices"], 2)
        self.assertEqual(ip120["multiport_slices"], 0)
        self.assertEqual(ip120["same_target_multiport_slices"], 0)
        self.assertEqual(ip120["scope"], "protegido sem papel confirmado")
        self.assertEqual(ip120["scan_tcp_findings"], 0)
        self.assertTrue(any("nao sao provas independentes" in w
                            for w in report["warnings"]))
        self.assertEqual(report["alerts_sent"], 0)
        for sql, _ in cur.sql:
            self.assertTrue(sql.startswith("SET STATEMENT max_statement_time=3 FOR SELECT"), sql)
            self.assertNotIn("INSERT", sql)
            self.assertNotIn("UPDATE", sql)
            self.assertNotIn("DELETE", sql)
            self.assertNotIn("orby_attack_events", sql)
            self.assertNotIn("telegram", sql.lower())

    def test_filtro_de_ip_e_sem_falso_sinal(self):
        report, cur = self.run_report(ip="45.238.171.121")
        self.assertEqual(report["source_count"], 1)
        self.assertEqual(report["preselected_matching_filter"], 3)
        self.assertEqual(report["preselected_outbound"], 3)
        self.assertEqual(report["sources"][0]["candidate_blocks"], 2)
        self.assertTrue(any(" AND ip=%s" in sql and
                            "45.238.171.121" in args for sql, args in cur.sql))
        self.assertTrue(any(" AND src_ip=%s" in sql and
                            "45.238.171.121" in args for sql, args in cur.sql))
        filtered, _ = self.run_report(ip="198.51.100.50")
        self.assertEqual(filtered["source_count"], 0)
        self.assertIn("pre-selecao", filtered["warnings"][0])

    def test_scan_sem_cobertura_nao_pode_ser_lido_como_zero(self):
        candidates, snapshots = data()
        cur = Cur(candidates)
        cur.scan_windows = []
        cur.scan_findings = []
        with mock.patch.object(soc.history, "load",
                               side_effect=[("complete", 6, rows, None, "")
                                            for rows in snapshots]):
            r = soc.audit(cur, END)
        self.assertEqual(r["scan_windows_observed"], 0)
        self.assertTrue(any("0/144" in x for x in r["warnings"]))
        self.assertTrue(all(source["scan_tcp_findings"] == 0
                            for source in r["sources"]))

    def test_scan_findings_sem_janela_gera_falha(self):
        candidates, snapshots = data()
        cur = Cur(candidates)
        cur.scan_windows = []
        with mock.patch.object(soc.history, "load",
                               side_effect=[("complete", 6, rows, None, "")
                                            for rows in snapshots]):
            with self.assertRaisesRegex(RuntimeError, "scan sem janela"):
                soc.audit(cur, END)

    def test_falha_fechada_se_bloco_historico_ausente(self):
        cur = Cur(windows=[(t, "complete", 6) for t in BUCKETS[1:]])
        with mock.patch.object(soc.history, "load") as load:
            with self.assertRaisesRegex(RuntimeError, "incompleto"):
                soc.audit(cur, END)
            self.assertEqual(load.call_count, 0)

    def test_falha_fechada_se_snapshot_mudar(self):
        candidates, _ = data()
        cur = Cur(candidates)
        with mock.patch.object(soc.history, "load",
                               side_effect=[("complete",6,[],None,""),
                                            ("gap",5,[],None,"incompleto")]) as load:
            with self.assertRaisesRegex(RuntimeError, "Snapshots 6h"):
                soc.audit(cur, END)
            self.assertEqual(load.call_count, 2)

    def test_erro_se_achado_nao_possui_snapshot(self):
        cur = Cur([candidate(BUCKETS[3], "45.238.171.121", 22)])
        with mock.patch.object(soc.history, "load",
                               side_effect=[("complete",6,[],None,"")]*4):
            with self.assertRaisesRegex(RuntimeError, "sem snapshot"):
                soc.audit(cur, END)

    def test_sem_achar_candidatos_ainda_cobre_quatro_blocos(self):
        cur = Cur([])
        with mock.patch.object(soc.history, "load",
                               side_effect=[("complete",6,[],None,"")]*4):
            r = soc.audit(cur, END)
        self.assertEqual(r["source_count"], 0)
        self.assertEqual(r["blocks_complete"], 4)

    def test_limite_candidatos_e_tipos(self):
        cur = Cur([candidate(BUCKETS[3], "45.238.171.121", 22)] *
                  (soc.MAX_CANDIDATES+1))
        with mock.patch.object(soc.history, "load") as load:
            with self.assertRaisesRegex(RuntimeError, "Limite de candidatos"):
                soc.audit(cur, END)
            load.assert_not_called()
        for raw in ("2026-12-23T11:01:00", "2026-12-23", "2026-13-23T11:00:00"):
            with self.assertRaises(ValueError):
                soc._parse_end(raw)
        self.assertEqual(soc._parse_end("2026-12-23T11:00:00"), END)
        with self.assertRaisesRegex(ValueError, "IP de filtro"):
            soc._ip_filter("not-an-ip")
        with self.assertRaisesRegex(ValueError, "IPv4"):
            soc._ip_filter("2001:db8::1")


if __name__ == "__main__":
    unittest.main()
