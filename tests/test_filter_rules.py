"""Alarmes por filtro: validacao, condicoes e ciclo completo (nfdump real + MariaDB)."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from fmn_filters import filter_rules as fr
from fmn_filters import flow_query as fq

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "nfcapd.20261101120000"
CFG = json.loads((ROOT / "rules" / "bidir.example.json").read_text())
PROFILE = json.loads((ROOT / "rules" / "cgnat-profiles.a10.json").read_text())
DB_ENABLED = os.environ.get("ORBYMON_TEST_DB") == "1" and os.environ.get("ORBYMON_DB_USER") and \
    os.path.exists(fq.NFDUMP)


def d(**kw):
    base = {"conditions": [{"metric": "mbps", "op": "gt", "value": 5}], "consecutive": 2, "resolve_after": 3,
            "report": {"agg": "dstip", "top": 3}}
    base.update(kw)
    return fr.validate("Regra teste", "@dst_rede", base, table=fq.macros(CFG, PROFILE))[2]


class ValidateTests(unittest.TestCase):
    def test_defaults_and_description(self):
        x = d()
        self.assertEqual(x["logic"], "and")
        self.assertEqual(x["retention_days"], 7)
        self.assertEqual(fr.describe(x), "Mbps > 5 · 2 min seguido(s)")
        y = d(conditions=[{"metric": "flows", "op": "above_avg", "value": 300, "window": 30}], logic="or")
        self.assertIn("300% acima da média de 30 min", fr.describe(y))

    def test_rejects(self):
        t = fq.macros(CFG, PROFILE)
        bad = [{"conditions": []}, {"conditions": [{"metric": "x", "op": "gt", "value": 1}]},
               {"conditions": [{"metric": "mbps", "op": "gt", "value": "abc"}]},
               {"conditions": [{"metric": "mbps", "op": "below_avg", "value": 150, "window": 10}]},
               {"conditions": [{"metric": "mbps", "op": "above_avg", "value": 50, "window": 500}]},
               {"conditions": [{"metric": "mbps", "op": "gt", "value": 1}], "consecutive": 99}]
        for b in bad:
            with self.assertRaises(fr.RuleError):
                fr.validate("Regra", "any", b, table=t)
        with self.assertRaises(fq.QueryError):
            fr.validate("Regra", "any; reboot", {"conditions": [{"metric": "mbps", "op": "gt", "value": 1}]}, table=t)
        with self.assertRaises(fr.RuleError):
            fr.validate("x", "any", {"conditions": [{"metric": "mbps", "op": "gt", "value": 1}]})


class CheckTests(unittest.TestCase):
    def s(self, mbps=0, pps=0, flows=0):
        return {"bps": mbps * 1e6, "pps": pps, "flows": flows, "bpp": 0}

    def test_fixed_and_logic(self):
        x = d(conditions=[{"metric": "mbps", "op": "gt", "value": 100}, {"metric": "pps", "op": "ge", "value": 1000}])
        self.assertTrue(fr.check(x, self.s(150, 1000), []))
        self.assertFalse(fr.check(x, self.s(150, 999), []))
        x["logic"] = "or"
        self.assertTrue(fr.check(x, self.s(150, 1), []))

    def test_average(self):
        x = d(conditions=[{"metric": "flows", "op": "above_avg", "value": 200, "window": 10}])
        hist = [self.s(flows=100)] * 10
        self.assertTrue(fr.check(x, self.s(flows=301), hist))       # > 100 x 3
        self.assertFalse(fr.check(x, self.s(flows=299), hist))
        self.assertFalse(fr.check(x, self.s(flows=1000), hist[:3]))  # pouco historico: nao dispara
        self.assertFalse(fr.check(x, self.s(flows=1000), [self.s()] * 10))   # media zero
        down = d(conditions=[{"metric": "mbps", "op": "below_avg", "value": 50, "window": 5}])
        self.assertTrue(fr.check(down, self.s(mbps=40), [self.s(mbps=100)] * 5))
        self.assertFalse(fr.check(down, self.s(mbps=60), [self.s(mbps=100)] * 5))


@unittest.skipUnless(DB_ENABLED, "defina ORBYMON_TEST_DB=1, ORBYMON_DB_* e instale nfdump")
class LifecycleTests(unittest.TestCase):
    """Minutos simulados: copias da fixture com mtime ajustado (2 arquivos de 30 s por minuto)."""

    def setUp(self):
        from fmn_filters.mysql_sink import connection_from_env
        self.db = connection_from_env()
        cur = self.db.cursor()
        for t in ("orby_filter_rule_samples", "orby_filter_rule_state", "orby_filter_incidents"):
            cur.execute("DELETE FROM " + t)
        cur.execute("DELETE FROM orby_filter_rules WHERE builtin=0")
        cur.execute("UPDATE orby_filter_rules SET enabled=0")
        cur.execute("DELETE FROM orby_attack_events WHERE detection='filter'")
        self.db.commit()
        self.tmp = Path(tempfile.mkdtemp())
        self.dir = self.tmp / "huawei"
        self.dir.mkdir()
        self.empty = self.tmp / "empty.nf"
        self.small = self.tmp / "small.nf"
        subprocess.run([fq.NFDUMP, "-r", str(FIXTURE), "-w", str(self.empty), "proto 250"], check=True,
                       capture_output=True)
        subprocess.run([fq.NFDUMP, "-r", str(FIXTURE), "-w", str(self.small), "dst ip 187.87.201.10"], check=True,
                       capture_output=True)
        self.now = datetime.now(timezone.utc).replace(tzinfo=None, second=0, microsecond=0)
        self.sent = []

    def tearDown(self):
        shutil.rmtree(self.tmp)
        self.db.close()

    def minute(self, minute, src):
        for half in (0, 30):
            t = minute.replace(tzinfo=timezone.utc).timestamp() + half + 30
            name = self.dir / ("nfcapd.%s" % datetime.fromtimestamp(t - 30, timezone.utc).strftime("%Y%m%d%H%M%S"))
            shutil.copy(src, name)
            os.utime(name, (t, t))

    def rule(self, name, expr, definition, enabled=1, direction="in"):
        n, e, dd = fr.validate(name, expr, definition, table=fq.macros(CFG, PROFILE))
        cur = self.db.cursor()
        cur.execute("INSERT INTO orby_filter_rules (name,enabled,severity,direction,expr,definition) "
                    "VALUES (%s,%s,'high',%s,%s,%s)", (n, enabled, direction, e, json.dumps(dd)))
        self.db.commit()
        return cur.lastrowid

    def run_at(self, now):
        class T:
            def __init__(s, out):
                s.out = out

            def send(s, text):
                s.out.append(text)
        from fmn_filters.notify_telegram import Formatter, Settings
        settings = Settings.from_env({"TELEGRAM_BOT_TOKEN": "1:" + "a" * 35, "TELEGRAM_CHAT_IDS": "1"})
        return fr.run(self.db, CFG, PROFILE, self.tmp, now=now, telegram=T(self.sent),
                      formatter=Formatter(settings), log=lambda *a: None)

    def incident(self, rid):
        cur = self.db.cursor()
        cur.execute("SELECT status,started_at,resolved_at,matches,top FROM orby_filter_incidents WHERE rule_id=%s",
                    (rid,))
        return cur.fetchall()

    def test_passive_builtin_rules_from_empty_state(self):
        """Primeira janela dos modelos no banco descartável. Repetir não duplica amostras."""
        from unittest.mock import patch
        cur = self.db.cursor()
        cur.execute("SELECT COUNT(*) FROM orby_filter_rules WHERE builtin=1")
        count = cur.fetchone()[0]
        self.assertGreaterEqual(count, 18, "carregue sql/filter_rules.sql na base de testes")
        cur.execute("UPDATE orby_filter_rules SET enabled=1 WHERE builtin=1")
        self.db.commit()
        minute = self.now - timedelta(minutes=3)
        self.minute(minute, FIXTURE)
        try:
            with patch.object(fr, "notify") as notify:
                for _ in range(2):
                    _, sent = fr.run(self.db, CFG, PROFILE, self.tmp, now=self.now)
                    self.assertEqual(sent, 0)
                    cur.execute("SELECT COUNT(*) FROM orby_filter_rule_state "
                                "WHERE last_bucket=%s AND last_error=''", (minute,))
                    self.assertEqual(cur.fetchone()[0], count)
                    cur.execute("SELECT COUNT(*),COUNT(DISTINCT rule_id) FROM orby_filter_rule_samples "
                                "WHERE bucket_utc=%s", (minute,))
                    self.assertEqual(cur.fetchone(), (count, count))
                notify.assert_not_called()
        finally:
            cur.execute("UPDATE orby_filter_rules SET enabled=0 WHERE builtin=1")
            self.db.commit()

    def test_passive_usual_requires_history_then_excludes_indirect_delivery(self):
        from fmn_filters import attack_analysis, mitigation
        rid = self.rule("Habitual passivo", "@dst_rede", {
            "conditions": [{"metric": "mbps", "op": "above_usual", "value": 300, "window": 7},
                           {"metric": "mbps", "op": "gt", "value": 5}],
            "logic": "and", "consecutive": 1, "per": "dstip", "report": {"agg": "dstip", "top": 2}})
        minute = self.now - timedelta(minutes=3)
        self.minute(minute - timedelta(minutes=1), FIXTURE)
        self.assertEqual(fr.run(self.db, CFG, PROFILE, self.tmp, now=self.now), ([], 0))
        cur = self.db.cursor()
        cur.execute("SELECT matched,threshold FROM orby_filter_rule_samples WHERE rule_id=%s", (rid,))
        self.assertEqual(cur.fetchall(), ((0, None),))
        # Quatro dias com onze amostras por dia de 1,5 Mbps. Alta de 300% gera limite de 6 Mbps.
        for day in range(1, 5):
            for offset in range(-5, 6):
                fr.save_sample(cur, rid, minute - timedelta(days=day, minutes=offset),
                               dict(bps=1500000, pps=100, flows=10, bpp=1875), False, None)
        self.db.commit()
        self.minute(minute, FIXTURE)
        actions, sent = fr.run(self.db, CFG, PROFILE, self.tmp, now=self.now)
        self.assertEqual(([a[0] for a in actions], sent), (["aberto"], 0))
        cur.execute("SELECT matched,threshold FROM orby_filter_rule_samples WHERE rule_id=%s AND bucket_utc=%s",
                    (rid, minute))
        self.assertEqual(cur.fetchone(), (1, 6000000))
        cur.execute("SELECT detection,notified_at IS NOT NULL FROM orby_attack_events WHERE detection='filter'")
        self.assertEqual(cur.fetchall(), (("filter", 1),))
        self.assertFalse(attack_analysis.should_notify(cur, {"detection": "filter"}, self.now))
        trigger = dict(min_severity="warning", rules=["Filtro: Habitual passivo"], min_mbps=0, min_pps=0)
        self.assertFalse(mitigation.candidates(cur, {"trigger": trigger}, minute))

    def test_fixed_threshold_open_remind_close(self):
        rid = self.rule("Flood no pool", "@dst_rede", {"conditions": [{"metric": "mbps", "op": "gt", "value": 5}],
                                                      "consecutive": 2, "resolve_after": 3,
                                                      "report": {"agg": "dstip", "top": 3}})
        base = self.now - timedelta(minutes=14)
        for i in range(3):
            self.minute(base + timedelta(minutes=i), self.empty)
        for i in range(3, 7):
            self.minute(base + timedelta(minutes=i), FIXTURE)          # ~7.8 Mbps contra 45.238.170.70
        for i in range(7, 12):
            self.minute(base + timedelta(minutes=i), self.empty)
        actions, sent = self.run_at(self.now)
        kinds = [a[0] for a in actions]
        self.assertEqual(kinds, ["aberto", "encerrado"])
        inc = self.incident(rid)
        self.assertEqual(len(inc), 1)
        status, started, resolved, matches, top = inc[0]
        self.assertEqual(status, "resolved")
        self.assertEqual(started, base + timedelta(minutes=3))
        self.assertEqual(matches, 4)
        top = json.loads(top)
        self.assertEqual(top[0]["key"], "45.238.170.70")
        self.assertEqual(top[0]["pool"], "NAT-POOL-08")
        self.assertEqual(len(self.sent), 2)
        self.assertIn("Alarme: Flood no pool", self.sent[0])
        self.assertIn("45.238.170.70", self.sent[0])
        self.assertIn("NAT-POOL-08", self.sent[0])
        self.assertIn("Alarme encerrado", self.sent[1])
        cur = self.db.cursor()
        cur.execute("SELECT rule_name,local_ip,scope,notified_at IS NOT NULL FROM orby_attack_events "
                    "WHERE detection='filter'")
        self.assertEqual(cur.fetchall(), (("Filtro: Flood no pool", "45.238.170.70", "cgnat_pool", 1),))
        cur.execute("SELECT COUNT(*),SUM(matched) FROM orby_filter_rule_samples WHERE rule_id=%s", (rid,))
        self.assertEqual(cur.fetchone(), (12, 4))
        # nada novo: segunda execucao nao repete avisos nem reprocessa minutos
        actions, sent = self.run_at(self.now)
        self.assertEqual((actions, sent), ([], 0))

    def test_passive_then_manual_delivery_without_replay(self):
        from unittest.mock import Mock
        from fmn_filters.notify_telegram import Formatter, Settings
        rid = self.rule("Entrega", "@dst_rede", {"conditions": [{"metric": "mbps", "op": "gt", "value": 5}],
                                                 "consecutive": 1, "report": {"agg": "dstip", "top": 2}})
        self.minute(self.now - timedelta(minutes=3), FIXTURE)
        actions, sent = fr.run(self.db, CFG, PROFILE, self.tmp, now=self.now)
        self.assertEqual(([a[0] for a in actions], sent), (["aberto"], 0))
        telegram = Mock()
        formatter = Formatter(Settings.from_env({"TELEGRAM_BOT_TOKEN": "1:" + "a" * 35, "TELEGRAM_CHAT_IDS": "1"}))
        cur = self.db.cursor()
        rules = {r["id"]: r for r in fr.load_rules(cur)}
        def deliver(now):
            return fr.notify(self.db, telegram, formatter, rules, now, recent_only=True)
        self.assertEqual(deliver(self.now + timedelta(hours=1)), 0)
        cur.execute("UPDATE orby_filter_rules SET enabled=0 WHERE id=%s", (rid,))
        self.assertEqual(deliver(self.now), 0)
        cur.execute("UPDATE orby_filter_rules SET enabled=1 WHERE id=%s", (rid,))
        self.assertEqual(deliver(self.now), 1)
        self.assertEqual(deliver(self.now), 0)
        telegram.send.assert_called_once()

    def test_relative_to_average_and_cooling(self):
        rid = self.rule("Pico relativo", "@dst_rede", {
            "conditions": [{"metric": "mbps", "op": "above_avg", "value": 200, "window": 5}],
            "consecutive": 1, "resolve_after": 10, "report": {"agg": "dstport", "top": 2}})
        base = self.now - timedelta(minutes=12)
        for i in range(6):
            self.minute(base + timedelta(minutes=i), self.small)        # linha de base baixa
        self.minute(base + timedelta(minutes=6), FIXTURE)               # pico muito acima da media
        for i in range(7, 10):
            self.minute(base + timedelta(minutes=i), self.small)
        actions, _ = self.run_at(self.now)
        self.assertEqual([a[0] for a in actions], ["aberto"])
        status = self.incident(rid)[0][0]
        self.assertEqual(status, "cooling")                             # ainda dentro do tempo de encerramento
        cur = self.db.cursor()
        cur.execute("SELECT status FROM orby_filter_rule_state WHERE rule_id=%s", (rid,))
        self.assertEqual(cur.fetchone()[0], "cooling")

    def test_per_ip_rule_saves_effective_limit_and_ip(self):
        rid = self.rule("Maior destino", "@dst_rede", {"conditions": [{"metric": "mbps", "op": "gt", "value": 5}],
                                                      "consecutive": 1, "report": {"agg": "dstip", "top": 3},
                                                      "per": "dstip"})
        self.minute(self.now - timedelta(minutes=3), FIXTURE)
        actions, _ = self.run_at(self.now)
        self.assertEqual([a[0] for a in actions], ["aberto"])
        cur = self.db.cursor()
        cur.execute("SELECT bps,threshold,top_key FROM orby_filter_rule_samples WHERE rule_id=%s", (rid,))
        bps, limit, key = cur.fetchone()
        self.assertEqual(key, "45.238.170.70")
        self.assertEqual(limit, 5e6)
        self.assertAlmostEqual(bps, 2 * 29400000 * 8 / 60)   # 2 arquivos de 30 s com o mesmo conteudo

    def test_disabled_rules_and_bad_filter(self):
        self.rule("Desligada", "@dst_rede", {"conditions": [{"metric": "mbps", "op": "gt", "value": 0}]}, enabled=0)
        bad = self.rule("Filtro ruim", "@dst_rede", {"conditions": [{"metric": "mbps", "op": "gt", "value": 0}]})
        self.db.cursor().execute("UPDATE orby_filter_rules SET expr='dst ip 1.2.3' WHERE id=%s", (bad,))
        self.db.commit()
        self.minute(self.now - timedelta(minutes=3), FIXTURE)
        actions, _ = self.run_at(self.now)
        self.assertEqual(actions, [])
        cur = self.db.cursor()
        cur.execute("SELECT last_error FROM orby_filter_rule_state WHERE rule_id=%s", (bad,))
        self.assertRegex(cur.fetchone()[0], r"incomplete IP|Can not parse/lookup 1[.]2[.]3 to an IP address")


class PerIpAndThresholdTests(unittest.TestCase):
    def s(self, mbps=0, pps=0):
        return {"bps": mbps * 1e6, "pps": pps, "flows": 0, "bpp": 0}

    def test_per_defaults_and_description(self):
        self.assertEqual(d()["per"], "total")
        x = d(per="dstip")
        self.assertEqual(x["per"], "dstip")
        self.assertTrue(fr.describe(x).startswith("maior destino: Mbps > 5"))
        self.assertEqual(d(per="qualquer")["per"], "total")

    def test_threshold_is_what_check_compares(self):
        fixed = d(conditions=[{"metric": "mbps", "op": "gt", "value": 500}])
        self.assertEqual(fr.threshold(fixed, []), 500)
        both = d(conditions=[{"metric": "mbps", "op": "above_avg", "value": 200, "window": 4},
                             {"metric": "mbps", "op": "gt", "value": 500}])
        hist = [self.s(mbps=1000)] * 4
        self.assertEqual(fr.threshold(both, hist), 3000)                # E: o maior (3x a media de 1000)
        self.assertTrue(fr.check(both, self.s(mbps=3001), hist))
        self.assertFalse(fr.check(both, self.s(mbps=2999), hist))
        self.assertIsNone(fr.threshold(both, []))                       # sem historico: nao dispara, sem linha
        self.assertFalse(fr.check(both, self.s(mbps=99999), []))
        either = dict(both, logic="or")
        self.assertEqual(fr.threshold(either, hist), 500)               # OU: o menor
        self.assertEqual(fr.threshold(either, []), 500)
        usual = d(conditions=[{"metric": "mbps", "op": "above_usual", "value": 300, "window": 7},
                              {"metric": "mbps", "op": "gt", "value": 500}])
        self.assertIsNone(fr.threshold(usual, [], [], datetime(2026, 11, 20, 12)))
        self.assertEqual(fr.to_unit(500, "mbps"), 500e6)
        self.assertEqual(fr.to_unit(500, "pps"), 500)

    def test_edge_filter_matches_f4(self):
        self.assertEqual(fr.edge_filter("x", "in", CFG), "(x) and (in if 85 or in if 86 or in if 334 or in if 336 or "
                                                          "in if 348 or in if 368 or in if 369)")
        self.assertTrue(fr.edge_filter("x", "out", CFG).startswith("(x) and (out if 85 or"))
        self.assertEqual(fr.edge_filter("x", "any", CFG), "x")
        self.assertEqual(fr.edge_filter("x", "in", dict(CFG, observation_ifindexes={"in": [], "out": []})), "x")


@unittest.skipUnless(os.path.exists(fq.NFDUMP), "nfdump nao instalado")
class MeasureTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        shutil.copy(FIXTURE, self.dir / FIXTURE.name)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_total_vs_biggest_ip(self):
        files = [FIXTURE.name]
        total = fr.measure(self.dir, files, "proto udp")
        top = fr.measure(self.dir, files, "proto udp", per="dstip", metric="mbps")
        self.assertEqual(total["key"], "")
        self.assertAlmostEqual(total["bps"], 29418000 * 8 / 60)
        self.assertEqual(top["key"], "45.238.170.70")
        self.assertAlmostEqual(top["bps"], 29400000 * 8 / 60)
        by_pps = fr.measure(self.dir, files, "proto udp", per="dstip", metric="pps")
        self.assertEqual(by_pps["key"], "45.238.170.70")
        none = fr.measure(self.dir, files, "proto 250", per="srcip")
        self.assertEqual((none["bps"], none["key"]), (0, ""))

    def test_edge_filter_runs_in_nfdump(self):
        files = [FIXTURE.name]
        inbound = fr.measure(self.dir, files, fr.edge_filter("any", "in", CFG))
        outbound = fr.measure(self.dir, files, fr.edge_filter("any", "out", CFG))
        everything = fr.measure(self.dir, files, "any")
        self.assertGreater(inbound["bps"], 0)
        self.assertGreater(outbound["bps"], 0)
        self.assertAlmostEqual(inbound["bps"] + outbound["bps"], everything["bps"])


@unittest.skipUnless(os.path.exists(fq.NFDUMP), "nfdump nao instalado")
class TestAllTests(unittest.TestCase):
    def test_simulates_every_rule_including_disabled_and_reports_errors(self):
        import io, contextlib
        tmp = Path(tempfile.mkdtemp())
        try:
            d_ = tmp / "huawei"
            d_.mkdir()
            now = datetime.now(timezone.utc).replace(tzinfo=None, second=0, microsecond=0)
            for i in range(3, 0, -1):
                m = now - timedelta(minutes=i)
                for half in (0, 30):
                    t = m.replace(tzinfo=timezone.utc).timestamp() + half + 30
                    f = d_ / ("nfcapd.%s" % datetime.fromtimestamp(t - 30, timezone.utc).strftime("%Y%m%d%H%M%S"))
                    shutil.copy(FIXTURE, f)
                    os.utime(f, (t, t))
            rows = [(1, "Tudo", 0, "high", "in", "@dst_rede", json.dumps(d())),
                    (2, "Quebrado", 1, "high", "in", "@inexistente", json.dumps(d()))]

            class Cur:
                def execute(self, sql, params=None):
                    pass

                def fetchall(self):
                    return rows

            class Db:
                def cursor(self):
                    return Cur()
            out = fr.test_all(Db(), CFG, PROFILE, tmp, minutes=5, now=now)
            self.assertGreaterEqual(out[0]["minutos"], 2)          # o minuto mais recente espera fechar
            self.assertFalse(out[0]["ligado"])
            self.assertGreater(out[0]["condicoes"][0]["max"], 0)
            self.assertIn("inexistente", out[1]["erro"])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                fr.print_test(out, 5)
            self.assertIn("Tudo", buf.getvalue())
            self.assertIn("ERRO", buf.getvalue())
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()


class PruneOrphanTests(unittest.TestCase):
    def test_disabled_or_deleted_rule_closes_open_incidents(self):
        from fmn_filters import filter_rules as fr
        sqls = []

        class Cur:
            def execute(self, sql, params=None):
                sqls.append(" ".join(sql.split()))

        class Db:
            def cursor(self):
                return Cur()

            def commit(self):
                pass

        fr.prune(Db(), [])
        close = [q for q in sqls if q.startswith("UPDATE orby_filter_incidents")]
        self.assertEqual(len(close), 1)
        self.assertIn("LEFT JOIN orby_filter_rules", close[0])
        self.assertIn("r.id IS NULL OR r.enabled=0", close[0])
