"""Prioridade SOC visual: nunca alterar veredito, NAT, Telegram nem severidade."""
import unittest

from fmn_filters.soc_priority import assess_priority


def case():
    key = dict(entity="187.87.201.139", entity_col="local_ip",
               direction="in", protocol="tcp", local_port=3389, remote_port=0)
    attack = dict(detection="flow", direction="in", severity="high")
    finding = dict(protocol="tcp", port=3389, kind="distributed",
                   peers=47, slices=36, records=705,
                   active_hours=6, qualified_hours=6, low_volume=False)
    corr = dict(long_history=[dict(hours=6, state="complete",
                                   available=6, findings=[finding]),
                              dict(hours=24, state="warming", available=14,
                                   findings=[])],
                signals=[dict(family="behavior")],
                missing=[], verdict="investigacao_humana", corroborated=False)
    return key, attack, corr


class SocPriorityTests(unittest.TestCase):
    def test_rdp_inbound_qualificado_6h_prioriza_sem_confirmar_ataque(self):
        key, attack, corr = case()
        r = assess_priority(key, attack, corr)
        self.assertEqual(r["level"], "priority")
        self.assertIn("Investigacao", r["label"])
        self.assertIn("47 origens", r["reason"])
        self.assertIn("6/6", r["reason"])
        self.assertTrue(any("nao confirma ataque" in n for n in r["notes"]))
        self.assertEqual(corr["verdict"], "investigacao_humana")
        self.assertFalse(corr["corroborated"])
        self.assertEqual(attack["severity"], "high")

    def test_porta_incorreta_nao_eleva_prioridade(self):
        key, attack, corr = case()
        key["local_port"] = 22
        r = assess_priority(key, attack, corr)
        self.assertEqual(r["level"], "suspect")

    def test_porta_desconhecida_ou_protocolo_desconhecido_nao_eleva(self):
        for invalid in ({"local_port": 0}, {"protocol": ""},
                        {"protocol": "udp"}, {"local_port": True}):
            with self.subTest(invalid=invalid):
                key, attack, corr = case()
                key.update(invalid)
                self.assertNotEqual(assess_priority(key, attack, corr)["level"], "priority")

    def test_cobertura_incompleta_nao_eleva(self):
        for state, available in (("warming", 5), ("gap", 5),
                                 ("policy", 6), ("complete", 5)):
            with self.subTest(state=state, available=available):
                key, attack, corr = case()
                corr["long_history"][0].update(state=state, available=available)
                self.assertNotEqual(assess_priority(key, attack, corr)["level"], "priority")

    def test_qualificacao_fraca_nao_eleva(self):
        for field, value in (("qualified_hours", 2), ("active_hours", 3),
                             ("peers", 23), ("slices", 11),
                             ("low_volume", True), ("qualified_hours", 7),
                             ("peers", True), ("kind", "persistent")):
            with self.subTest(field=field, value=value):
                key, attack, corr = case()
                corr["long_history"][0]["findings"][0][field] = value
                self.assertNotEqual(assess_priority(key, attack, corr)["level"], "priority")

    def test_ip_publico_compartilhado_nao_recebe_prioridade_alta(self):
        key, attack, corr = case()
        key.update(direction="out", entity="45.238.171.6", local_port=50321,
                   remote_port=22)
        corr["long_history"][0]["findings"][0].update(
            port=22, kind="persistent", peers=83, active_hours=5,
            qualified_hours=2)
        r = assess_priority(key, attack, corr)
        self.assertEqual(r["level"], "suspect")
        self.assertIn("compartilhado", r["reason"])
        self.assertTrue(any("MikroTik" in n for n in r["notes"]))

    def test_c2_reputacao_isolado_ou_mesmo_com_historia_nao_prioriza(self):
        key, attack, corr = case()
        attack["detection"] = "c2"
        r = assess_priority(key, attack, corr)
        self.assertEqual(r["level"], "context")
        self.assertIn("Indicador", r["reason"])

    def test_portas_nat_nao_viram_ataque_confirmado(self):
        key, attack, corr = case()
        attack["detection"] = "nat"
        r = assess_priority(key, attack, corr)
        self.assertEqual(r["level"], "context")
        self.assertIn("operacional", r["reason"])

    def test_tcp_volumoso_compativel_transferencia_nao_prioriza(self):
        key, attack, corr = case()
        r = assess_priority(key, attack, corr, {"label": "TCP volumoso — verificar trafego legitimo"})
        self.assertEqual(r["level"], "context")

    def test_sem_historia_flow_suspeito_nao_confirmado(self):
        key, attack, corr = case()
        corr.update(long_history=[], signals=[], missing=["historico"])
        r = assess_priority(key, attack, corr)
        self.assertEqual(r["level"], "suspect")
        self.assertTrue(any("incompletas" in n for n in r["notes"]))

    def test_sem_ocorrencia_contextual_e_sem_erro(self):
        key, attack, corr = case()
        self.assertEqual(assess_priority(key, None, corr)["level"], "context")
        self.assertEqual(assess_priority(None, None, None)["level"], "context")


if __name__ == "__main__":
    unittest.main()
