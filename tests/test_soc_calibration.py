"""Auditoria SOC: denominadores, limites, dedup de janelas e SQL read-only."""
import json
import unittest
from datetime import datetime, timedelta

from fmn_filters import soc_calibration as cal

END = datetime(2026, 12, 22, 18)


def item(ip="187.87.201.139", direction="in", peers=52, slices=31,
         qualified=6, active=6, port=3389, kind="distributed", low=False,
         detail=True):
    info = dict(active_hours=active, hourly_qualified=qualified, low_volume=low)
    return ("tcp", direction, kind, "Rede propria", ip, port,
            peers, slices, 276, json.dumps(info) if detail else "{}")


class Cur:
    def __init__(self, windows=(), findings=(), end=END):
        self.windows = list(windows)
        self.findings = list(findings)
        self.end = end
        self.rows = []
        self.calls = []

    def execute(self, sql, args=()):
        self.calls.append((sql, args))
        if "SELECT MAX(bucket_end)" in sql:
            self.rows = [(self.end,)]
        elif "FROM orby_behavior_long_windows" in sql:
            self.rows = self.windows
        elif "FROM orby_behavior_long_findings" in sql:
            self.rows = self.findings
        else:
            raise AssertionError("Consulta inesperada: " + sql[:100])

    def fetchall(self):
        return list(self.rows)


def window(at=END, state="complete", available=6):
    return (at, state, available, 100, 3, "")


class CalibrationTests(unittest.TestCase):
    def test_24h_nao_inventa_cobertura_ou_zero_sinal(self):
        cur = Cur([window(), window(END-timedelta(hours=1), "gap", 5)])
        report = cal.audit(cur, END, 24)
        self.assertEqual(report["windows_complete"], 1)
        self.assertEqual(report["hours_expected"], 24)
        self.assertEqual(report["window_states"]["gap"], 1)
        self.assertEqual(report["window_states"]["missing"], 22)
        self.assertEqual(report["strong_observations"], 0)
        self.assertTrue(report["warnings"])

    def test_cenario_conservador_contem_subconjunto_do_atual(self):
        prior = END - timedelta(hours=1)
        rows = [
            (END,)+item(ip="187.87.201.139", peers=52, slices=31, qualified=6),
            (prior,)+item(ip="187.87.201.139", peers=52, slices=31, qualified=6),
            (END,)+item(ip="187.87.201.141", peers=28, slices=13, qualified=4),
            (END,)+item(ip="45.238.171.6", direction="out", peers=80),
        ]
        cur = Cur([window(), window(prior)], rows)
        report = cal.audit(cur, END, 2)
        self.assertEqual(report["preselected_findings"], 4)
        self.assertEqual(report["preselected_inbound"], 3)
        self.assertEqual(report["preselected_outbound"], 1)
        self.assertEqual(report["strong_observations"], 3)
        self.assertEqual(report["strong_unique_signatures"], 2)
        self.assertEqual(report["strong_repeated_windows"], 1)
        self.assertEqual(
            [x["observations"] for x in report["scenarios"]], [3, 2, 2])
        self.assertEqual(
            [x["unique_signatures"] for x in report["scenarios"]], [2, 1, 1])
        self.assertEqual(report["top_signatures"][0]["windows"], 2)
        self.assertEqual(report["top_signatures"][0]["last_peers"], 52)
        self.assertEqual(report["telegram_sent"], 0)

    def test_faltou_metadado_conta_mas_nao_e_elegivel(self):
        rows = [(END,)+item(detail=False), (END,)+item(ip="187.87.201.140")]
        report = cal.audit(Cur([window()], rows), END, 1)
        self.assertEqual(report["metadata_incomplete"], 1)
        self.assertEqual(report["strong_observations"], 1)
        self.assertEqual(report["strong_unique_signatures"], 1)

    def test_todas_janelas_incompletas_nao_consultam_achados(self):
        cur = Cur([window(state="warming", available=2)])
        report = cal.audit(cur, END, 1)
        self.assertEqual(report["windows_complete"], 0)
        self.assertEqual(report["preselected_findings"], 0)
        self.assertFalse(any("FROM orby_behavior_long_findings" in sql for sql, _ in cur.calls))

    def test_nao_faz_escrita_nem_consulta_f4_ou_telegram(self):
        cur = Cur([window()], [(END,)+item()])
        cal.audit(cur, END, 1)
        for sql, _ in cur.calls:
            self.assertIn("SET STATEMENT max_statement_time=3 FOR SELECT", sql)
            self.assertNotIn("orby_attack_events", sql)
            self.assertNotIn("telegram", sql.lower())
            self.assertNotIn("orby_soc_cases", sql)
            self.assertNotIn("INSERT", sql)
            self.assertNotIn("UPDATE", sql)
            self.assertNotIn("DELETE", sql)

    def test_cobertura_nao_trata_completo_parcial_como_ok(self):
        cur = Cur([window(state="complete", available=5)])
        r = cal.audit(cur, END, 1)
        self.assertEqual(r["windows_complete"], 0)
        self.assertEqual(r["window_states"]["incomplete"], 1)

    def test_limite_de_achados_falha_sem_resultado_parcial(self):
        repeated = [(END,)+item()] * (cal.MAX_FINDINGS+1)
        with self.assertRaisesRegex(RuntimeError, "nenhum resultado parcial"):
            cal.audit(Cur([window()], repeated), END, 1)

    def test_valida_periodo_horario_e_tipos(self):
        cur = Cur([window()])
        for hours in (0, 25, True, 1.5):
            with self.subTest(hours=hours), self.assertRaises(ValueError):
                cal.audit(cur, END, hours)
        with self.assertRaises(ValueError):
            cal.audit(cur, END+timedelta(minutes=1), 1)

    def test_usa_ultima_janela_se_fim_omisso(self):
        cur = Cur([window()])
        r = cal.audit(cur, None, 1)
        self.assertEqual(r["end_utc"], END)
        self.assertTrue(any("SELECT MAX(bucket_end)" in q for q, _ in cur.calls))


if __name__ == "__main__":
    unittest.main()
