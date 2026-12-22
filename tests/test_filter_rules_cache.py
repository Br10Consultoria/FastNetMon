"""O cache de inventario nfcapd nao muda semantica de filtros nem grava resultados."""
import unittest
from datetime import datetime, timedelta
from unittest import mock

from fmn_filters import filter_rules as fr


class CacheFilesTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 22, 3, 20)
        self.rule = {"id": 1, "name": "Teste", "enabled": 1, "expr": "any", "direction": "in",
                     "severity": "warning", "definition": {
                         "logic": "and", "conditions": [{"metric": "mbps", "op": "gt", "value": 1}],
                         "per": "total", "consecutive": 2, "resolve_after": 5,
                         "report": {"agg": "dstip", "top": 3}, "retention_days": 7
                     }}
        self.available = {self.now-timedelta(minutes=i): ["nfcapd.%02d" % i]
                          for i in range(4, 0, -1)}

    def test_simulate_usa_snapshot_sem_reler_diretorio(self):
        with mock.patch.object(fr, "minute_files", side_effect=AssertionError("rescan proibido")), \
             mock.patch.object(fr.fq, "expand", return_value="any"), \
             mock.patch.object(fr, "measure", return_value={"bps": 2e6, "pps": 10, "flows": 2, "bpp": 100, "key": ""}) as measure:
            points = fr.simulate("/tmp/fake", "any", self.rule["definition"], {}, self.now,
                                 minutes=3, available_minutes=self.available)
        self.assertEqual(len(points), 3)
        self.assertEqual(measure.call_count, 3)
        self.assertEqual([p["opens"] for p in points], [False, True, False])

    def test_run_usa_um_inventario_para_duas_regras(self):
        rules = [self.rule, {**self.rule, "id": 2, "name": "Outra"}]
        inventory = []
        calls = []

        class Cursor:
            def execute(self, statement):
                pass
            def fetchall(self):
                return [tuple(r[k] for k in fr.RULE_FIELDS) for r in rules]

        class DB:
            def cursor(self):
                return Cursor()

        def inventory_once(*args):
            inventory.append(args)
            return self.available

        def evaluate(db, rule, flow_dir, table, now, scopes, source, log, cfg,
                     available_minutes=None):
            calls.append((rule["id"], available_minutes))
            return []

        cfg = {"source": "huawei", "observation_ifindexes": {"in": [], "out": []}}
        with mock.patch.object(fr.fq, "macros", return_value={}), \
             mock.patch("fmn_filters.bidir_config.build_scopes", return_value=None), \
             mock.patch.object(fr, "minute_files", side_effect=inventory_once), \
             mock.patch.object(fr, "evaluate_rule", side_effect=evaluate), \
             mock.patch.object(fr, "prune"):
            actions, sent = fr.run(DB(), cfg, {}, "/tmp/fake", now=self.now)
        self.assertEqual((actions, sent), ([], 0))
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0][1], self.now - fr.CATCH_UP)
        self.assertEqual([r[0] for r in calls], [1, 2])
        self.assertTrue(all(snapshot is self.available for _, snapshot in calls))

    def test_reprocessamento_preserva_recorte_por_regra(self):
        state = {"last_bucket": self.now - timedelta(minutes=3),
                 "streak": 0, "status": "normal"}
        class DB:
            def cursor(self):
                return object()
        used = []
        def measure(flow_dir, files, expanded, **kwargs):
            used.extend(files)
            return {"bps": 0, "pps": 0, "flows": 0, "bpp": 0, "key": ""}
        with mock.patch.object(fr, "load_state", return_value=state), \
             mock.patch.object(fr.fq, "expand", return_value="any"), \
             mock.patch.object(fr, "minute_files", side_effect=AssertionError("rescan proibido")), \
             mock.patch.object(fr, "measure", side_effect=measure), \
             mock.patch.object(fr, "history", return_value=[]), \
             mock.patch.object(fr, "usual_samples", return_value=[]), \
             mock.patch.object(fr, "open_incident", return_value=None), \
             mock.patch.object(fr, "save_sample"), \
             mock.patch.object(fr, "threshold", return_value=1):
            class Cur:
                def execute(self, *args):
                    pass
            class DB2:
                def cursor(self):
                    return Cur()
                def commit(self):
                    pass
            fr.evaluate_rule(DB2(), self.rule, "/tmp/fake", {}, self.now,
                             available_minutes=self.available)
        self.assertEqual(used, ["nfcapd.02", "nfcapd.01"])


if __name__ == "__main__":
    unittest.main()
