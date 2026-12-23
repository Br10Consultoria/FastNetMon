"""Matriz SOC: cobertura, papéis in/out, TCP/UDP, C2 e CGNAT."""
import json
import unittest
from datetime import datetime, timedelta
from unittest import mock

from fmn_filters import soc_evidence_matrix as soc

END = datetime(2026, 12, 23, 11)
START = END - timedelta(hours=24)
BLOCKS = [END - timedelta(hours=h) for h in (18, 12, 6, 0)]
TARGET = "187.87.201.139"
PUBLIC = "45.238.171.121"


def finding(end, ip, direction, kind, port,
            peers=40, slices=30, qualified=4, proto="tcp",
            network="Rede propria"):
    return (end, proto, direction, kind, network, ip, port,
            peers, slices, 80, json.dumps({
                "active_hours": 6, "hourly_qualified": qualified,
                "low_volume": False}))


def snapshot(proto, direction, src, dst, port, stamp, count=1):
    return [proto, direction, "Rede propria", src, dst, port, stamp, count]


class Scope:
    def classification_origin(self, ip):
        if ip == PUBLIC:
            return "cgnat_pool"
        return "explicit_dedicated"


class Cursor:
    def __init__(self, candidates=None, complete=True):
        self.candidates = list(candidates or [])
        self.complete = complete
        self.queries = []
        self.rows = []
        self.window_rows = [(b, "complete", 6) for b in BLOCKS]
        self.hash_rows = [
            (START + timedelta(hours=i), "same") for i in range(1, 25)]
        self.scan_rows = [
            (START + timedelta(minutes=i*10),)
            for i in range(1, 145)]
        self.udp_rows = self.scan_rows[:3]
        self.tcp_hits = [
            (END, "out", "horizontal", PUBLIC, "22",
             json.dumps({"evidence": [{"dst_ip": "203.0.113.9"}],
                         "truncated": False})),
            (END - timedelta(minutes=10), "in", "horizontal",
             "198.51.100.10", "3389",
             json.dumps({"evidence": [{"dst_ip": TARGET}],
                         "truncated": True})),
        ]
        self.udp_hits = [
            (START + timedelta(minutes=10), "out", "vertical",
             PUBLIC, "203.0.113.99",
             json.dumps({"evidence": [{"dst_ip": "203.0.113.99"}]}))
        ]
        self.threat_out = [(PUBLIC, "192.0.2.4", "tcp", "bot")]
        self.threat_in = [(TARGET, "192.0.2.5", "tcp", "bot")]

    def execute(self, sql, args=()):
        self.queries.append((sql, args))
        if "MAX(bucket_end)" in sql:
            self.rows = [(END,)]
        elif "FROM orby_behavior_long_windows" in sql:
            self.rows = self.window_rows if self.complete else self.window_rows[:-1]
        elif "FROM orby_behavior_long_findings" in sql:
            self.rows = ([row for row in self.candidates if row[5] == args[-2]]
                         if " AND ip=%s" in sql else self.candidates)
        elif "FROM orby_behavior_snapshots" in sql:
            self.rows = self.hash_rows
        elif "FROM orby_scan_windows" in sql:
            self.rows = self.scan_rows
        elif "FROM orby_udp_windows" in sql:
            self.rows = self.udp_rows
        elif "FROM orby_scan_findings" in sql:
            self.rows = self.tcp_hits
        elif "FROM orby_udp_findings" in sql:
            self.rows = self.udp_hits
        elif "FROM orby_threat_hits" in sql:
            self.rows = self.threat_out
        elif "FROM orby_threat_inbound" in sql:
            self.rows = self.threat_in
        else:
            raise AssertionError("Consulta inesperada: " + sql)

    def fetchall(self):
        return list(self.rows)


def example():
    return [
        *[finding(b, TARGET, "in", "distributed", 3389,
                  peers=52, slices=36, qualified=6) for b in BLOCKS],
        finding(BLOCKS[2], PUBLIC, "out", "persistent", 21, qualified=2),
        finding(BLOCKS[2], PUBLIC, "out", "persistent", 22, qualified=2),
        finding(BLOCKS[1], "45.238.171.6", "out", "persistent", 22,
                qualified=2),
        finding(BLOCKS[3], "45.238.171.6", "out", "persistent", 22,
                qualified=2),
        finding(BLOCKS[2], "198.51.100.10", "in", "persistent", 22,
                qualified=1),
        finding(BLOCKS[2], "203.0.113.9", "out", "distributed", 22,
                qualified=1),
    ]


def snapshot_parts():
    return [
        [
            snapshot("tcp", "in", "198.51.100.10", TARGET, 3389, 100),
        ],
        [
            snapshot("tcp", "in", "198.51.100.11", TARGET, 3389, 200),
            snapshot("tcp", "out", "45.238.171.6", "203.0.113.8", 22, 200),
        ],
        [
            snapshot("tcp", "in", "198.51.100.10", TARGET, 3389, 300),
            snapshot("tcp", "in", "198.51.100.10", TARGET, 22, 301),
            snapshot("tcp", "out", PUBLIC, "203.0.113.9", 21, 300),
            snapshot("tcp", "out", PUBLIC, "203.0.113.9", 22, 300),
            snapshot("tcp", "out", PUBLIC, "203.0.113.10", 993, 300),
            snapshot("tcp", "out", PUBLIC, "203.0.113.20", 22, 301),
            snapshot("udp", "out", PUBLIC, "203.0.113.99", 53, 301),
            snapshot("tcp", "out", "45.238.171.6", "203.0.113.9", 22, 300),
        ],
        [
            snapshot("tcp", "in", "198.51.100.12", TARGET, 3389, 400),
            snapshot("tcp", "out", "45.238.171.6", "203.0.113.9", 22, 400),
        ]
    ]


def make_run(cur, parts=None, end=END, ip=None, classifier=None):
    parts = snapshot_parts() if parts is None else parts
    with mock.patch.object(
        soc.hist, "load",
        side_effect=[("complete", 6, part, (5, 12), "") for part in parts]
    ) as load:
        result = soc.audit(cur, end=end, ip_filter=ip,
                           classifier=classifier or Scope())
    return result, load.call_count


class MatrixTests(unittest.TestCase):
    def test_entrada_saida_e_destino_nao_inverter_ip(self):
        cur = Cursor(example())
        r, calls = make_run(cur)
        self.assertEqual(calls, 4)
        self.assertEqual(r["blocks_complete"], 4)
        self.assertEqual(r["candidate_observations"], 10)
        self.assertEqual(r["candidate_signatures"], 6)
        self.assertEqual(r["sources_total"], 5)
        self.assertEqual(r["scan_coverage"]["tcp"]["observed"], 144)
        self.assertEqual(r["scan_coverage"]["udp"]["observed"], 3)
        self.assertEqual(r["alerts_sent"], 0)

        by = {x["ip"]: x for x in r["sources"]}
        target = by[TARGET]
        self.assertEqual(target["role"], "alvo_local")
        self.assertEqual(target["review_class"], "REVISAO_PRIORITARIA_ENTRADA")
        self.assertEqual(target["candidate_blocks"], 4)
        self.assertEqual(target["scan_findings"], 1)
        self.assertEqual(target["scan_evidence_limited"], 1)
        self.assertEqual(target["c2_listed_remotes"], 1)
        self.assertEqual(target["nat_attribution"], "not_performed")

        cgnat = by[PUBLIC]
        self.assertEqual(cgnat["role"], "origem_publica_observada")
        self.assertEqual(cgnat["scope_origin"], "cgnat_pool")
        self.assertEqual(cgnat["review_class"], "CGNAT_AGREGADO")
        self.assertEqual(cgnat["candidate_ports"], [21, 22])
        self.assertEqual(cgnat["snapshot_ports"], [21, 22, 993])
        self.assertEqual(cgnat["multiport_slices"], 1)
        self.assertEqual(cgnat["same_peer_multiport_slices"], 1)
        self.assertEqual(cgnat["c2_listed_remotes"], 1)
        self.assertFalse(cgnat["public_source_port_known"])
        self.assertFalse(cgnat["notification_eligible"])

        external = by["198.51.100.10"]
        self.assertEqual(external["role"], "origem_externa_observada")
        self.assertEqual(external["review_class"], "ORIGEM_EXTERNA_A_REVISAR")
        self.assertEqual(external["scope_origin"], "not_local_role")

        remote = by["203.0.113.9"]
        self.assertEqual(remote["role"], "destino_externo_observado")
        self.assertEqual(remote["review_class"], "DESTINO_EXTERNO_CONTEXTO")
        for sql, _ in cur.queries:
            self.assertTrue(sql.startswith("SET STATEMENT max_statement_time=3 FOR SELECT"))
            for token in ("INSERT", "UPDATE", "DELETE", "orby_soc_cases"):
                self.assertNotIn(token, sql)

    def test_cobertura_6h_incompleta_impede_todo_relatorio(self):
        cur = Cursor(example(), complete=False)
        with mock.patch.object(soc.hist, "load") as load:
            with self.assertRaisesRegex(RuntimeError, "incompleta"):
                soc.audit(cur, END)
            load.assert_not_called()

    def test_hash_politica_diferente_impede_comparacao(self):
        cur = Cursor(example())
        cur.hash_rows[5] = (cur.hash_rows[5][0], "changed")
        with mock.patch.object(soc.hist, "load") as load:
            with self.assertRaisesRegex(RuntimeError, "politica de coleta mudou"):
                soc.audit(cur, END)
            load.assert_not_called()

    def test_snapshot_incompleto_falha_fechado(self):
        cur = Cursor(example())
        with mock.patch.object(
            soc.hist, "load", side_effect=[
                ("complete", 6, [], (5,12), ""),
                ("gap", 5, [], None, "sem hora"),
            ]
        ) as load:
            with self.assertRaisesRegex(RuntimeError, "Snapshot"):
                soc.audit(cur, END)
            self.assertEqual(load.call_count, 2)

    def test_scan_incompleto_nao_e_zero_de_ataques(self):
        cur = Cursor(example())
        cur.udp_rows = []
        cur.udp_hits = []
        r, _ = make_run(cur)
        self.assertEqual(r["scan_coverage"]["udp"]["status"], "partial")
        self.assertTrue(any("scan udp 0/144" in note for note in r["warnings"]))

    def test_scan_inbound_horizontal_so_relaciona_evidencia_destino(self):
        cur = Cursor(example())
        # Sem alvo explicitamente evidenciado, src_ip externo nao relaciona
        # o achado horizontal ao IP monitorado.
        cur.tcp_hits[1] = (
            END-timedelta(minutes=10), "in", "horizontal",
            "198.51.100.10", "3389",
            json.dumps({"evidence": [{"dst_ip": "192.0.2.123"}]})
        )
        r, _ = make_run(cur)
        target = next(x for x in r["sources"] if x["ip"] == TARGET)
        self.assertEqual(target["scan_findings"], 0)

    def test_ausencia_c2_nao_pode_parecer_zero_valido(self):
        cur = Cursor(example())
        class MissingThreat(Cursor):
            def execute(self, sql, args=()):
                if "FROM orby_threat_hits" in sql:
                    raise RuntimeError("table missing")
                super().execute(sql, args)
        failing = MissingThreat(cur.candidates)
        r, _ = make_run(failing)
        self.assertEqual(r["c2_context_status"]["out"], "unavailable")
        self.assertTrue(any("C2 nao disponivel" in w for w in r["warnings"]))

    def test_filtrar_ip_aplica_sql_parametrizado(self):
        cur = Cursor(example())
        r, _ = make_run(cur, ip=PUBLIC)
        self.assertEqual(r["sources_total"], 1)
        self.assertEqual(r["candidate_observations"], 2)
        self.assertTrue(any("AND ip=%s" in q and PUBLIC in args
                            for q, args in cur.queries))
        self.assertTrue(any("AND src_ip=%s" in q and PUBLIC in args
                            for q, args in cur.queries))

    def test_valida_end_e_limitacoes(self):
        for invalid in ("2026-12-23T11:15:00", "2030-01-01", "invalid"):
            with self.assertRaises(ValueError):
                soc._parse_end(invalid)
        with self.assertRaises(ValueError):
            soc.audit(Cursor(), END + timedelta(minutes=3))
        with self.assertRaises(ValueError):
            soc.audit(Cursor(), END, ip_filter="not-ip")
        cur = Cursor(example())
        cur.hash_rows.pop()
        with mock.patch.object(soc.hist, "load") as load:
            with self.assertRaisesRegex(RuntimeError, "Historico horario"):
                soc.audit(cur, END)
            load.assert_not_called()

    def test_limite_de_candidatos_impede_parcial(self):
        cur = Cursor([finding(BLOCKS[-1], PUBLIC, "out", "persistent", 22)] *
                     (soc.MAX_CANDIDATES + 1))
        with mock.patch.object(soc.hist, "load") as load:
            with self.assertRaisesRegex(RuntimeError, "Limite de candidatos"):
                soc.audit(cur, END)
            load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
