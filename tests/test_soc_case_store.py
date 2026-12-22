"""Casos SOC persistentes: transacoes, idempotencia, estados e isolamento de NAT."""
import copy
from datetime import datetime, timedelta, timezone
import unittest
from unittest import mock

from fmn_filters import soc_case_store as sc

END = datetime(2026, 12, 22, 18)


def candidate(**change):
    row = dict(ip="187.87.201.139", direction="in", protocol="tcp",
               port=3389, network="Rede propria", kind="distributed",
               peers=52, slices=36, records=740, active_hours=6,
               qualified_hours=6, low_volume=False,
               status="REVISAO_MANUAL_PRIORITARIA")
    row.update(change)
    return row


class MemoryDB:
    """Simula as escritas SQL essenciais com BEGIN/COMMIT/ROLLBACK."""
    def __init__(self):
        self.cases = {}
        self.observations = {}
        self.decisions = []
        self.executed = []
        self.commit_count = 0
        self.rollback_count = 0
        self.fail_on = None
        self._snapshot = None

    def begin(self):
        self._snapshot = copy.deepcopy((
            self.cases, self.observations, self.decisions
        ))

    def commit(self):
        self.commit_count += 1
        self._snapshot = None

    def rollback(self):
        self.rollback_count += 1
        if self._snapshot is not None:
            self.cases, self.observations, self.decisions = self._snapshot
            self._snapshot = None

    def cursor(self):
        return MemoryCursor(self)


class MemoryCursor:
    def __init__(self, db):
        self.db = db
        self.rowcount = 0
        self.result = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, args):
        self.db.executed.append((sql, args))
        self.rowcount, self.result = 0, []
        if self.db.fail_on and self.db.fail_on in sql:
            raise RuntimeError("falha SQL simulada")
        if sql.startswith("INSERT IGNORE INTO orby_soc_cases"):
            case_id, ip, direction, proto, port, network, kind, first, last, status, peers, records, qualified = args
            if case_id not in self.db.cases:
                self.db.cases[case_id] = dict(
                    case_id=case_id, ip=ip, direction=direction,
                    protocol=proto, port=port, network=network, kind=kind,
                    state="new", first_seen_utc=first, last_seen_utc=last,
                    observation_count=0, last_preview_status=status,
                    last_peers=peers, last_records=records,
                    last_qualified_hours=qualified, review_note="",
                    reviewed_by="", reviewed_at_utc=None, closed_at_utc=None,
                )
                self.rowcount = 1
        elif sql.startswith("INSERT IGNORE INTO orby_soc_case_observations"):
            case_id, bucket, status, peers, slices, records, qualified = args
            key = (case_id, bucket)
            if key not in self.db.observations:
                self.db.observations[key] = dict(
                    case_id=case_id, bucket_end=bucket,
                    preview_status=status, peers=peers, slices=slices,
                    records=records, qualified_hours=qualified,
                )
                self.rowcount = 1
        elif sql.startswith("UPDATE orby_soc_cases SET observation_count"):
            (fresh, first, t1, status, t2, peers, t3, records,
             t4, qualified, last, case_id) = args
            c = self.db.cases[case_id]
            c["observation_count"] += fresh
            c["first_seen_utc"] = min(c["first_seen_utc"], first)
            if c["last_seen_utc"] <= t1:
                c["last_preview_status"] = status
            if c["last_seen_utc"] <= t2:
                c["last_peers"] = peers
            if c["last_seen_utc"] <= t3:
                c["last_records"] = records
            if c["last_seen_utc"] <= t4:
                c["last_qualified_hours"] = qualified
            c["last_seen_utc"] = max(c["last_seen_utc"], last)
            self.rowcount = 1
        elif sql.startswith("SELECT state,review_note FROM orby_soc_cases"):
            c = self.db.cases.get(args[0])
            self.result = [] if c is None else [(c["state"], c["review_note"])]
        elif sql.startswith("UPDATE orby_soc_cases SET state"):
            state, note, actor, state2, case_id = args
            c = self.db.cases[case_id]
            c.update(state=state, review_note=note, reviewed_by=actor,
                     reviewed_at_utc=END, closed_at_utc=END if state2=="closed" else None)
            self.rowcount = 1
        elif sql.startswith("INSERT INTO orby_soc_case_decisions"):
            case_id, before, after, actor, note = args
            self.db.decisions.append(dict(
                case_id=case_id, old_state=before, new_state=after,
                actor=actor, note=note, decided_at_utc=END,
            ))
            self.rowcount = 1
        elif "FROM orby_soc_cases" in sql and "ORDER BY last_seen_utc DESC" in sql:
            self.result = [
                tuple(x[k] for k in sc.CASE_COLUMNS)
                for x in sorted(self.db.cases.values(),
                                key=lambda x: x["last_seen_utc"], reverse=True)[:args[0]]
            ]
        elif "FROM orby_soc_case_decisions" in sql and "ORDER BY id DESC" in sql:
            self.result = [
                (r["case_id"], r["old_state"], r["new_state"],
                 r["actor"], r["note"], r["decided_at_utc"])
                for r in self.db.decisions[::-1][:args[0]]
            ]
        else:
            raise AssertionError("SQL inesperada: " + sql[:120])

    def fetchone(self):
        return self.result[0] if self.result else None

    def fetchall(self):
        return list(self.result)


class PersistentSocTests(unittest.TestCase):
    def setUp(self):
        self.db = MemoryDB()

    def test_identidade_estavel_sem_identificar_assinante(self):
        id1 = sc.case_identity(candidate())
        self.assertEqual(len(id1), 64)
        self.assertEqual(id1, sc.case_identity(candidate(records=900, peers=100)))
        for change in ({"ip": "187.87.201.140"},
                       {"port": 22}, {"protocol": "udp"},
                       {"network": "Rede parceiro"}):
            self.assertNotEqual(id1, sc.case_identity(candidate(**change)))

    def test_entrada_invalida_e_publico_compartilhado_nao_entram(self):
        for change in ({"direction": "out"}, {"port": 0},
                       {"port": True}, {"ip": "ip invalido"},
                       {"protocol": "sctp"}, {"network": ""},
                       {"network": "x"*161}, {"kind": "persistent"}):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    sc.case_identity(candidate(**change))

    def test_registro_da_mesma_janela_nao_duplica(self):
        item = candidate()
        first = sc.sync(self.db, END, [item])
        second = sc.sync(self.db, END, [item])
        self.assertEqual(first["cases_created"], 1)
        self.assertEqual(first["observations_added"], 1)
        self.assertEqual(second["cases_created"], 0)
        self.assertEqual(second["observations_added"], 0)
        self.assertEqual(len(self.db.cases), 1)
        self.assertEqual(len(self.db.observations), 1)
        self.assertEqual(next(iter(self.db.cases.values()))["observation_count"], 1)
        self.assertEqual(self.db.commit_count, 2)

    def test_outra_janela_atualiza_ultima_e_quantidade(self):
        sc.sync(self.db, END, [candidate(peers=52)])
        later = END + timedelta(hours=1)
        sc.sync(self.db, later, [candidate(peers=60, records=900,
                                          status="REVISAO_MANUAL_REPETIDA")])
        case = next(iter(self.db.cases.values()))
        self.assertEqual(case["first_seen_utc"], END)
        self.assertEqual(case["last_seen_utc"], later)
        self.assertEqual(case["observation_count"], 2)
        self.assertEqual(case["last_peers"], 60)
        self.assertEqual(case["last_preview_status"], "REVISAO_MANUAL_REPETIDA")

    def test_historico_antigo_nao_substitui_ultimo_resumo(self):
        sc.sync(self.db, END, [candidate(peers=52)])
        sc.sync(self.db, END-timedelta(hours=1), [candidate(peers=30)])
        case = next(iter(self.db.cases.values()))
        self.assertEqual(case["last_peers"], 52)
        self.assertEqual(case["first_seen_utc"], END-timedelta(hours=1))
        self.assertEqual(case["observation_count"], 2)

    def test_descartados_cgnat_e_dados_incompletos_nao_geram_caso(self):
        proposals = [
            candidate(direction="out", ip="45.238.171.6", status="DESCARTADO"),
            candidate(status="DADOS_INCOMPLETOS"),
            candidate(status="REVISAO_MANUAL_PRIORITARIA", qualified_hours=2),
        ]
        r = sc.sync(self.db, END, proposals)
        self.assertEqual(r["skipped"], 3)
        self.assertEqual(r["cases_seen"], 0)
        self.assertEqual(self.db.cases, {})

    def test_encerramento_exige_nota_e_cria_decisao(self):
        sc.sync(self.db, END, [candidate()])
        cid = next(iter(self.db.cases))
        with self.assertRaisesRegex(ValueError, "justificativa"):
            sc.set_state(self.db, cid, "closed", "", "admin")
        self.assertTrue(sc.set_state(self.db, cid, "closed", "RDP isolado por firewall", "admin"))
        self.assertEqual(self.db.cases[cid]["state"], "closed")
        self.assertEqual(self.db.decisions[-1]["old_state"], "new")
        self.assertEqual(self.db.decisions[-1]["new_state"], "closed")
        self.assertFalse(sc.set_state(self.db, cid, "closed", "RDP isolado por firewall", "admin"))
        self.assertEqual(len(self.db.decisions), 1)

    def test_encerrado_persiste_e_atribuicao_nunca_muda(self):
        sc.sync(self.db, END, [candidate()])
        cid = next(iter(self.db.cases))
        sc.set_state(self.db, cid, "closed", "Exposicao bloqueada", "admin")
        sc.sync(self.db, END+timedelta(hours=1),
                [candidate(status="REVISAO_MANUAL_REPETIDA", peers=75)])
        c = self.db.cases[cid]
        self.assertEqual(c["state"], "closed")
        self.assertEqual(c["review_note"], "Exposicao bloqueada")
        self.assertEqual(c["observation_count"], 2)
        with self.db.cursor() as cur:
            listing = sc.list_cases(cur)
        self.assertEqual(len(listing), 1)
        self.assertTrue(listing[0]["reappeared"])

    def test_operador_reabre_explicitamente_com_auditoria(self):
        sc.sync(self.db, END, [candidate()])
        cid = next(iter(self.db.cases))
        sc.set_state(self.db, cid, "closed", "Fechado", "admin")
        sc.set_state(self.db, cid, "in_review", "Atividade retornou", "admin")
        self.assertEqual(self.db.cases[cid]["state"], "in_review")
        self.assertIsNone(self.db.cases[cid]["closed_at_utc"])
        self.assertEqual(len(self.db.decisions), 2)

    def test_historico_decisoes_retorna_mais_recente(self):
        sc.sync(self.db, END, [candidate()])
        cid = next(iter(self.db.cases))
        sc.set_state(self.db, cid, "in_review", "Investigar", "admin")
        sc.set_state(self.db, cid, "closed", "Verificado", "admin")
        with self.db.cursor() as cur:
            recent = sc.list_decisions(cur)
        self.assertEqual([x["new_state"] for x in recent], ["closed", "in_review"])

    def test_falha_no_meio_da_transacao_desfaz_tudo(self):
        self.db.fail_on = "INSERT IGNORE INTO orby_soc_case_observations"
        with self.assertRaisesRegex(RuntimeError, "falha SQL"):
            sc.sync(self.db, END, [candidate()])
        self.assertEqual(self.db.cases, {})
        self.assertEqual(self.db.observations, {})
        self.assertEqual(self.db.rollback_count, 1)

    def test_estado_nao_e_alterado_se_auditoria_falhar(self):
        sc.sync(self.db, END, [candidate()])
        cid = next(iter(self.db.cases))
        self.db.fail_on = "INSERT INTO orby_soc_case_decisions"
        with self.assertRaisesRegex(RuntimeError, "falha SQL"):
            sc.set_state(self.db, cid, "closed", "Teste", "admin")
        self.assertEqual(self.db.cases[cid]["state"], "new")
        self.assertEqual(self.db.decisions, [])

    def test_valida_identidade_estado_operador_e_horario(self):
        sc.sync(self.db, END, [candidate()])
        cid = next(iter(self.db.cases))
        for identity, state, actor, note in (
            ("xxx", "closed", "admin", "ok"), (cid, "deleted", "admin", "ok"),
            (cid, "closed", "", "ok"), (cid, "closed", "admin", "x"*501)):
            with self.assertRaises(ValueError):
                sc.set_state(self.db, identity, state, note, actor)
        with self.assertRaises(ValueError):
            sc.sync(self.db, datetime(2026,12,22,tzinfo=timezone.utc), [])
        with self.assertRaises(ValueError):
            sc.sync(self.db, END, [candidate()]*101)

    def test_so_sql_de_casos_sem_telegram_ou_f4_write(self):
        sc.sync(self.db, END, [candidate()])
        for sql, _ in self.db.executed:
            upper = sql.upper()
            self.assertNotIn("TELEGRAM", upper)
            self.assertNotIn("ORBY_ATTACK_EVENTS", upper)
            self.assertNotIn("MITIGATION", upper)
            self.assertNotIn("DELETE FROM", upper)


if __name__ == "__main__":
    unittest.main()
