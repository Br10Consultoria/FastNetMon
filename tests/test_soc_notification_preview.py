"""Simulador SOC: filtro F4 exato, historico 6h e dedup read-only."""
import json
import unittest
from datetime import datetime, timedelta

from fmn_filters.soc_notification_preview import (
    _detail, _has_f4, _strong, classify, preview, MAX_CURRENT,
)


END = datetime(2026, 12, 22, 14, 0)


def finding(**override):
    item = dict(protocol="tcp", direction="in", kind="distributed",
                network="Rede propria", ip="187.87.201.139", port=3389,
                peers=47, slices=36, records=732, active_hours=6,
                qualified_hours=6, low_volume=False)
    item.update(override)
    return item


def row(item):
    detail = json.dumps({"active_hours": item.get("active_hours"),
                         "hourly_qualified": item.get("qualified_hours"),
                         "low_volume": item.get("low_volume")})
    return (item["protocol"], item["direction"], item["kind"],
            item["network"], item["ip"], item["port"],
            item["peers"], item["slices"], item["records"], detail)


class Cursor:
    def __init__(self, now=END, now_rows=None, prior_rows=None, f4_rows=None,
                 state="complete", available=6):
        self.now = now
        self.now_rows = now_rows or []
        self.prior_rows = prior_rows or []
        self.f4_rows = f4_rows or []
        self.state = state
        self.available = available
        self.calls = []
        self.rows = []

    def execute(self, sql, args):
        self.calls.append((sql, args))
        if "FROM orby_behavior_long_windows" in sql:
            if "state='complete'" in sql:
                self.rows = [(self.now,)]
            else:
                self.rows = [(self.state, self.available)]
        elif "FROM orby_behavior_long_findings" in sql:
            if "bucket_end=%s" in sql:
                self.rows = list(self.now_rows)
            else:
                self.rows = list(self.prior_rows)
        elif "FROM orby_attack_events" in sql:
            self.rows = [(x,) for x in self.f4_rows]
        else:
            raise AssertionError("SQL nao esperado")

    def fetchall(self):
        return self.rows


class PreviewTests(unittest.TestCase):
    def test_rdp_forte_com_f4_vira_proposta_nao_envio(self):
        r = classify(finding(), END, [END-timedelta(hours=1)])
        self.assertEqual(r["status"], "NOVO_NA_SIMULACAO")
        self.assertIn("proposta", r["reason"])

    def test_sem_f4_exato_vira_revisao_manual_sem_telegram(self):
        r = classify(finding(), END, [])
        self.assertEqual(r["status"], "REVISAO_MANUAL_PRIORITARIA")
        self.assertIn("sem evento F4", r["reason"])
        self.assertIn("nao enviar Telegram", r["reason"])

    def test_sem_f4_no_historico_repetido_nao_gera_novo_aviso(self):
        prior = END - timedelta(hours=1)
        r = classify(finding(), END, [], [(prior, finding())])
        self.assertEqual(r["status"], "REVISAO_MANUAL_REPETIDA")
        self.assertIn("Nenhum Telegram", r["reason"])

    def test_revisao_manual_nao_duplica_quando_anterior_era_fraco(self):
        prior = END - timedelta(hours=1)
        previous = finding(qualified_hours=2)
        r = classify(finding(), END, [], [(prior, previous)])
        self.assertEqual(r["status"], "REVISAO_MANUAL_PRIORITARIA")

    def test_revisao_manual_e_proposta_f4_sao_separadas(self):
        prior = END - timedelta(hours=1)
        f4_current = [END - timedelta(minutes=20)]
        # Hora anterior nao tem F4 na sua janela; ha proposta nova.
        r = classify(finding(), END, f4_current, [(prior, finding())])
        self.assertEqual(r["status"], "NOVO_NA_SIMULACAO")
        # Sem F4 atual, a mesma historia gera somente repeticao manual.
        manual = classify(finding(), END, [], [(prior, finding())])
        self.assertEqual(manual["status"], "REVISAO_MANUAL_REPETIDA")

    def test_duplicata_da_mesma_identidade_qualificada_24h(self):
        prior = END-timedelta(hours=1)
        seen = [END-timedelta(hours=2)]
        r = classify(finding(), END, seen, [(prior, finding())])
        self.assertEqual(r["status"], "REPETIDO_NA_SIMULACAO")

    def test_nao_deduplica_quando_f4_so_na_janela_atual(self):
        prior = END-timedelta(hours=1)
        # O evento F4 ocorreu depois do fechamento da janela anterior.
        seen = [END-timedelta(minutes=20)]
        r = classify(finding(), END, seen, [(prior, finding())])
        self.assertEqual(r["status"], "NOVO_NA_SIMULACAO")

    def test_rdp_qualificado_de_saida_nao_e_aviso(self):
        r = classify(finding(direction="out", ip="45.238.171.6"),
                     END, [END-timedelta(hours=1)])
        self.assertEqual(r["status"], "DESCARTADO")

    def test_portas_novas_e_cgnat_nao_elegiveis(self):
        for port in (21, 22, 23, 3306, 3389):
            with self.subTest(port=port):
                item = finding(direction="out", ip="45.238.171.6", port=port,
                               kind="persistent", qualified_hours=2)
                self.assertFalse(_strong(item))
                self.assertEqual(classify(item, END)["status"], "DESCARTADO")

    def test_low_volume_ou_qualificacao_fraca_nao_elegivel(self):
        for change in ({"low_volume": True}, {"qualified_hours": 2},
                       {"active_hours": 3}, {"peers": 23},
                       {"slices": 11}, {"port": 0},
                       {"protocol": "unknown"}):
            with self.subTest(change=change):
                self.assertFalse(_strong(finding(**change)))

    def test_f4_forado_da_janela_ou_no_limite_final_nao_corrobora(self):
        self.assertFalse(_has_f4([END], END))
        self.assertFalse(_has_f4([END-timedelta(hours=7)], END))
        self.assertTrue(_has_f4([END-timedelta(hours=6)], END))

    def test_incerteza_sobre_truncamento_rejeita(self):
        self.assertEqual(classify(finding(), END, [END-timedelta(hours=1)],
                                  f4_complete=False)["status"], "DADOS_INCOMPLETOS")
        self.assertEqual(classify(finding(), END, [END-timedelta(hours=1)],
                                  prior_complete=False)["status"], "DADOS_INCOMPLETOS")

    def test_metadados_invalidos_nao_elevam(self):
        for data in ('{}', 'invalid', '{"active_hours": true, "hourly_qualified":6, "low_volume":false}',
                     '{"active_hours":6, "hourly_qualified":7, "low_volume":false}',
                     '{"active_hours":6, "hourly_qualified":6, "low_volume":"false"}'):
            with self.subTest(data=data):
                self.assertIsNone(_detail(data))

    def test_preview_completo_so_consulta_f4_para_elegivel(self):
        candidate = finding()
        shared = finding(direction="out", network="Rede parceiro", ip="45.238.171.6",
                         kind="persistent", port=22)
        c = Cursor(now_rows=[row(candidate), row(shared)],
                   f4_rows=[END-timedelta(minutes=30)])
        end, proposals = preview(c)
        self.assertEqual(end, END)
        self.assertEqual([x["status"] for x in proposals],
                         ["NOVO_NA_SIMULACAO", "DESCARTADO"])
        self.assertEqual(sum("FROM orby_attack_events" in sql for sql, _ in c.calls), 1)
        self.assertFalse(any(q.lstrip().upper().startswith(
            ("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE")) for q, _ in c.calls))
        self.assertTrue(all("max_statement_time" in sql for sql, _ in c.calls))

    def test_f4_sql_exige_ip_local_porta_e_protocolo(self):
        c = Cursor(now_rows=[row(finding())], f4_rows=[])
        preview(c)
        sql, args = next((sql, args) for sql, args in c.calls if "FROM orby_attack_events" in sql)
        self.assertIn("local_ip=%s AND local_port=%s", sql)
        self.assertEqual(args[:3], ("tcp", "187.87.201.139", 3389))

    def test_estado_incompleto_24h_nao_contamina_6h(self):
        c = Cursor(now_rows=[row(finding())], f4_rows=[])
        _, out = preview(c)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "REVISAO_MANUAL_PRIORITARIA")
        self.assertFalse(any("horizon=24" in sql for sql, _ in c.calls))

    def test_preview_repeticao_manual_sem_f4_nao_escreve(self):
        previous = END - timedelta(hours=1)
        c = Cursor(now_rows=[row(finding())],
                   prior_rows=[(previous,) + row(finding())], f4_rows=[])
        _, out = preview(c)
        self.assertEqual(out[0]["status"], "REVISAO_MANUAL_REPETIDA")
        self.assertEqual(sum("FROM orby_attack_events" in sql for sql, _ in c.calls), 1)
        self.assertFalse(any(
            "telegram" in sql.lower() or
            sql.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
            for sql, _ in c.calls))

    def test_sem_f4_gerado_por_filtro_desligado_nao_bloqueia_visualizacao(self):
        c = Cursor(now_rows=[row(finding())], f4_rows=[])
        _, out = preview(c)
        self.assertEqual(out[0]["status"], "REVISAO_MANUAL_PRIORITARIA")
        self.assertIn("sem evento F4", out[0]["reason"])

    def test_janela_6h_incompleta_bloqueia_execucao(self):
        c = Cursor(state="warming", available=5)
        with self.assertRaisesRegex(RuntimeError, "complete 6/6"):
            preview(c)

    def test_limite_de_candidatos_rejeita_resultado_parcial(self):
        c = Cursor(now_rows=[row(finding())] * (MAX_CURRENT+1))
        with self.assertRaisesRegex(RuntimeError, "nenhum resultado parcial"):
            preview(c)


if __name__ == "__main__":
    unittest.main()
