"""Avaliacao de rotulos humanos nao presume precision/recall reais."""
import unittest
from fmn_filters import soc_review_evaluation as evaluate


class EvaluationTests(unittest.TestCase):
    def sample(self):
        sources = [
            dict(direction="in", kind="distributed", protocol="tcp",
                 network="Rede propria", ip="187.87.201.139",
                 review_class="REVISAO_PRIORITARIA_ENTRADA"),
            dict(direction="out", kind="persistent", protocol="tcp",
                 network="Rede propria", ip="45.238.171.121",
                 review_class="CGNAT_AGREGADO"),
            dict(direction="out", kind="persistent", protocol="tcp",
                 network="Rede propria", ip="45.238.171.6",
                 review_class="CORRELACAO_PARA_REVISAO"),
        ]
        report = {"sources": sources, "sources_total": len(sources),
                  "sources_truncated": False}
        return report, sources

    def test_amostra_sem_estimar_falsos_negativos(self):
        report, sources = self.sample()
        labels = [
            {**sources[0], "verdict": "attack"},
            {**sources[1], "verdict": "inconclusive"},
            {**sources[2], "verdict": "benign"},
        ]
        r = evaluate.evaluate(report, labels)
        self.assertEqual(r["reviewed_attack"], 1)
        self.assertEqual(r["reviewed_benign"], 1)
        self.assertEqual(r["reviewed_inconclusive"], 1)
        self.assertEqual(r["priority_reviewed"], 2)
        self.assertEqual(r["reviewed_priority_positive_fraction"], 0.5)
        self.assertIsNone(r["recall"])
        self.assertIsNone(r["false_negative_rate"])
        self.assertIsNone(r["full_precision"])
        self.assertTrue(r["read_only"])

    def test_zero_rotulos_nao_e_zero_de_precisao(self):
        report, _ = self.sample()
        r = evaluate.evaluate(report, [])
        self.assertIsNone(r["reviewed_priority_positive_fraction"])
        self.assertEqual(r["labels_matched"], 0)

    def test_rejeitar_resultado_incompleto(self):
        report, _ = self.sample()
        report["sources_truncated"] = True
        with self.assertRaisesRegex(ValueError, "parcial"):
            evaluate.evaluate(report, [])
        report["sources_truncated"] = False
        report["sources_total"] = 4
        with self.assertRaisesRegex(ValueError, "incompleto"):
            evaluate.evaluate(report, [])

    def test_rejeitar_rotulos_duplicados_e_invalidos(self):
        report, sources = self.sample()
        same = {**sources[0], "verdict": "attack"}
        with self.assertRaisesRegex(ValueError, "duplicado"):
            evaluate.evaluate(report, [same, same])
        with self.assertRaisesRegex(ValueError, "invalido"):
            evaluate.evaluate(report, [{**sources[0], "verdict": "unknown"}])

    def test_rotulo_sem_candidato_nao_inventa_falso_negativo(self):
        report, _ = self.sample()
        labels = [dict(direction="out", kind="persistent", protocol="tcp",
                       network="Outra", ip="192.0.2.123", verdict="attack")]
        r = evaluate.evaluate(report, labels)
        self.assertEqual(r["labels_not_in_candidates"], 1)
        self.assertIsNone(r["recall"])


if __name__ == "__main__":
    unittest.main()
