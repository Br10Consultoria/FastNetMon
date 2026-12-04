import unittest
from datetime import datetime,timedelta
from fmn_filters.evidence_triage import classify
class Tests(unittest.TestCase):
    def test_destination_is_not_attacker(self):
        r=classify("192.0.2.1",{"DDoS BGP — IP como destino":{"rows":[(1,)]}})
        self.assertEqual(r["roles"][0]["label"],"Destino observado")
        self.assertEqual(r["priority"],"Revisão prioritária")
    def test_overlapping_periods_not_independent_votes(self):
        one=(1,"tcp","out","persistent","Rede","192.0.2.1",9200,12,3,14)
        long=(1,6,"tcp","out","persistent","Rede","192.0.2.1",9200,24,6,25)
        r=classify("192.0.2.1",{"Comportamento horário — IP de origem persistente ou destino concentrado":{"rows":[one]},"Comportamento 6/24h — janelas terminadas no período (podem começar antes)":{"rows":[long]}})
        self.assertEqual(len(r["reasons"]),1)
        self.assertEqual(r["priority"],"Revisar evidências")
    def test_failed_sources_no_false_clean(self):
        r=classify("192.0.2.1",{"Saúde das fontes C2 — estado atual":{"rows":[("a",None,"error")]}})
        self.assertTrue(r["incomplete"])
        self.assertEqual(r["priority"],"Inconclusivo — cobertura limitada")
    def test_same_window_tcp_udp_not_two(self):
        row=(datetime(2026,12,4,12),"out","horizontal","192.0.2.1","9200",5,1,5)
        sections={"Varreduras "+p+" — IP como origem ou alvo vertical":{"rows":[row]} for p in ("TCP","UDP")}
        self.assertEqual(classify("192.0.2.1",sections)["priority"],"Revisar evidências")
