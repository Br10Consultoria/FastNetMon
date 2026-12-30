"""Triagem SOC nao intrusiva: classificacoes informativas e profiling."""
import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta

from fmn_filters import attacks

from fmn_filters.soc_triage import assess
from fmn_filters.filter_rules import print_test


class TriagemSocTests(unittest.TestCase):
    def test_f4_cgnat_com_pacotes_grandes_nao_confirma_ddos(self):
        event = {"detection": "flow", "direction": "in", "scope": "cgnat_subscriber",
                 "entity_col": "subscriber_ip", "entity": "100.64.66.2",
                 "protocol": "tcp", "pps": 44646, "mbps": 535.02,
                 "remote_ips": 7, "syn_ratio": 0, "remote_port": 0}
        result = assess(event)
        self.assertIn("TCP volumoso", result["label"])
        self.assertIn("transferencia", result["reason"])
        self.assertIn("subscriber_ip", " ".join(result["notes"]))
        self.assertIn("Porta zero", " ".join(result["notes"]))
        self.assertNotIn("confirmado", result["label"])

    def test_agrupamento_preserva_syn_e_nao_rebaixa_pico_diferente(self):
        base = {
            "event_time": datetime(2026, 12, 21, 14, 1), "rule_name": "IN TCP volumetrico",
            "severity": "high", "detection": "flow", "direction": "in",
            "scope": "cgnat_subscriber", "pool": "NAT-POOL-09",
            "local_ip": "45.238.171.68", "subscriber_ip": "100.64.69.160",
            "protocol": "tcp", "local_port": 0, "remote_port": 0,
            "pps": 48572, "mbps": 582.08, "remote_ips": 6, "syn_ratio": 0.0,
            "details": {"minutes": 2, "top_remote_ips": ["155.133.227.19"]}
        }
        ordinary, _ = attacks.group_events([base])
        self.assertEqual(ordinary[0]["syn_ratio"], 0.0)
        self.assertEqual(ordinary[0]["entity"], "100.64.69.160")
        self.assertIn("TCP volumoso", assess(ordinary[0])["label"])
        higher_syn = {**base, "event_time": base["event_time"] + timedelta(minutes=2),
                      "syn_ratio": 0.8}
        grouped, _ = attacks.group_events([base, higher_syn])
        self.assertEqual(grouped[0]["syn_ratio"], 0.8)
        self.assertIn("Anomalia", assess(grouped[0])["label"])

    def test_f4_pico_com_sinais_fortes_nao_descarta_ataque(self):
        result = assess({"detection": "flow", "direction": "in", "protocol": "tcp",
                         "pps": 100000, "mbps": 100, "remote_ips": 2000, "syn_ratio": 0.90})
        self.assertIn("Anomalia", result["label"])
        self.assertIn("antes de confirmar", result["reason"])

    def test_c2_de_proxy_nao_equivale_infeccao(self):
        result = assess({"detection": "c2", "scope": "dedicated", "direction": "out",
                         "entity_col": "local_ip", "entity": "45.238.171.1",
                         "rule": "C2/botnet: aigogo", "severity": "high"})
        self.assertIn("indicador", result["label"])
        self.assertIn("Nao confirma malware", result["reason"])
        self.assertIn("NAT compartilhado", " ".join(result["notes"]))
        self.assertNotIn("confirmado", result["label"])

    def test_nat_portas_nao_e_ddos(self):
        result = assess({"detection": "nat", "scope": "cgnat_private",
                         "direction": "out", "allocs": 7200, "active_ports": 18600})
        self.assertIn("operacional", result["label"])
        self.assertIn("nao sao medidas de DDoS", result["reason"])

    def test_dados_incompletos_e_invalidos_sem_inventar_numero(self):
        for value in (None, "bad", float("inf"), -1, True):
            with self.subTest(value=value):
                result = assess({"detection": "flow", "direction": "in",
                                 "protocol": "tcp", "pps": value, "mbps": 500,
                                 "remote_ips": 7, "syn_ratio": 0})
                self.assertIn("Anomalia", result["label"])
        self.assertIn("Dados insuficientes", assess(None)["label"])

    def test_tempo_por_regra_aparece_apenas_no_dry_run(self):
        lines = [{"nome": "Regra de teste", "ligado": True, "minutos": 28,
                  "casaram": 1, "abririam": 0, "duracao_s": 3.2,
                  "condicoes": [{"medida": "pps", "op": "gt",
                                "valor": 100, "max": 102, "p95": 34.1}]}]
        target = io.StringIO()
        with redirect_stdout(target):
            print_test(lines, 30)
        self.assertIn("3.2s", target.getvalue())
        self.assertIn("Regra de teste", target.getvalue())
        self.assertIn("nenhum aviso enviado", target.getvalue())


if __name__ == "__main__":
    unittest.main()


class ConfidenceTests(unittest.TestCase):
    def test_limits_and_missing(self):
        from fmn_filters.soc_triage import confidence
        a=dict(detection="flow", matched_limits=["min_pps","min_pps"],matched_minutes=3)
        self.assertIn("Sinal",confidence(a))
        a["matched_limits"].append("min_mbps")
        self.assertIn("simultâneos",confidence(a))
        self.assertNotIn("concordantes",confidence(a,dict(corroborated=True,missing=["scan"])))
        self.assertIn("concordantes",confidence(a,dict(corroborated=True)))
        for kind in ("nat","c2"):
            self.assertNotIn("concordantes",confidence(dict(detection=kind),dict(corroborated=True)))
