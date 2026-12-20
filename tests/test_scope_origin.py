"""Escopos F4: classificacao de rede protegida nao comprova IP dedicado."""
import unittest
from types import SimpleNamespace

from fmn_filters.scopes import ScopeMap
from fmn_filters.flow_query import annotate


def scope():
    return ScopeMap({
        "inside_private_cidrs": ["100.64.64.0/20"],
        "protected_cidrs": ["45.238.170.0/23"],
        "cgnat_pools": ["45.238.171.64/26"],
        "cgnat_pool_metadata": {
            "45.238.171.64/26": {"name": "NAT-POOL-09", "max_users_per_ip": 32}
        },
        "dedicated_public_cidrs": ["45.238.170.0/26"],
        "infrastructure_public_cidrs": ["45.238.170.64/27"],
    })


class ClassificationOriginTests(unittest.TestCase):
    def test_classifies_real_world_examples_without_breaking_scope(self):
        m = scope()
        self.assertEqual(m.classify("45.238.171.3")[0], "dedicated")
        self.assertEqual(m.classification_origin("45.238.171.3"), "protected_fallback")
        self.assertEqual(m.classification_origin("45.238.171.120"), "cgnat_pool")
        self.assertEqual(m.classification_origin("45.238.170.22"), "explicit_dedicated")
        self.assertEqual(m.classification_origin("45.238.170.70"), "infrastructure")
        self.assertEqual(m.classification_origin("100.64.68.214"), "cgnat_private")
        self.assertEqual(m.classification_origin("8.8.8.8"), "external")
        self.assertEqual(m.classification_origin("not-an-ip"), "invalid")

    def test_result_does_not_call_unregistered_ip_dedicated(self):
        m = scope()
        res = SimpleNamespace(
            rows=[{"Origem": "45.238.171.3"}, {"Origem": "45.238.171.120"},
                  {"Origem": "45.238.170.22"}], notes=[])
        annotate(res, scopes=m)
        self.assertIn("papel não confirmado", res.rows[0]["_tags"]["Origem"])
        self.assertIn("pool NAT-POOL-09", res.rows[1]["_tags"]["Origem"])
        self.assertIn("dedicado (cadastrado)", res.rows[2]["_tags"]["Origem"])


if __name__ == "__main__":
    unittest.main()
