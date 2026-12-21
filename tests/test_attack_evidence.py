"""Ataques: só evidências medidas, correlação em leitura, sem Telegram/mitigação."""
from datetime import datetime, timedelta
import math
from pathlib import Path
import unittest
from unittest.mock import Mock

from fmn_filters import attack_evidence as ae
from fmn_filters import bidir_detector

ROOT = Path(__file__).resolve().parents[1]
T = datetime(2026, 12, 21, 12, 0)


def window(offset, *, pps=1000, mbps=10, flows=100, remotes=5,
           minutes=5, ports=2):
    return {
        "bucket_utc": T + timedelta(minutes=offset*5),
        "packets": pps*300, "bytes": mbps*1e6*300/8,
        "flows": flows, "remotes": remotes, "remote_ports": ports,
        "observed_minutes": minutes,
    }


HIST = [window(-24+i,pps=1000 + (i%3)*100,remotes=5+(i%3))
        for i in range(21)]
NOW = [window(i,pps=20000,mbps=200,remotes=75) for i in range(3)]
POLICY = {
    "min_pps":10000, "min_mbps":50, "min_remote_ips":25,
    "pps_over_baseline_p95":5, "remotes_over_baseline_p95":3,
}


class AttackEvidenceTests(unittest.TestCase):
    def test_units_and_no_double_sample_factor(self):
        w=ae.metrics(window(0,pps=80000,mbps=600,flows=1200))
        self.assertEqual(w["pps_estimated"],80000)
        self.assertEqual(w["mbps_estimated"],600)
        self.assertEqual(w["flow_records_per_s"],4)
        self.assertEqual(w["unique_remote_ips"],5)
        self.assertEqual(w["minutes_visible_ratio"],1)
        self.assertEqual(ae.percentile([1,2,3,4,5]),5)

    def test_no_policy_never_labels_an_attack(self):
        r=ae.correlate(NOW,HIST,local_ip="45.238.171.3",protocol="udp",
                       counter_multiplier=100,edge_dedup_confirmed=True)
        self.assertEqual(r["status"],"baseline_ready_for_calibration")
        self.assertIn("observed_vs_baseline",r["evidence"])
        self.assertEqual(r["counter_multiplier_applied_upstream"],100)
        self.assertIsNone(r["operator_policy"])
        self.assertEqual(r["confidence"],"not_confirmed")
        self.assertFalse(r["telegram_allowed"])
        self.assertFalse(r["mitigation_allowed"])

    def test_explicit_policy_correlates_but_not_confirmed(self):
        r=ae.correlate(NOW,HIST,local_ip="45.238.171.3",protocol="tcp",
                       counter_multiplier=100,policy=POLICY,edge_dedup_confirmed=True)
        self.assertEqual(r["status"],"correlated_candidate_unverified")
        self.assertEqual(len(r["evidence"]["observed_vs_baseline"]),3)
        self.assertGreater(r["evidence"]["observed_vs_baseline"][0]["pps_over_p95"],5)
        self.assertFalse(r["telegram_allowed"])
        self.assertNotIn("confirmed",r["status"])

    def test_cdn_like_volume_without_diversity_does_not_correlate(self):
        peak=[window(i,pps=60000,mbps=800,remotes=5) for i in range(3)]
        r=ae.correlate(peak,HIST,local_ip="45.238.171.3",protocol="udp",
                       counter_multiplier=100,policy=POLICY,edge_dedup_confirmed=True)
        self.assertEqual(r["status"],"criteria_not_met")
        self.assertFalse(r["telegram_allowed"])

    def test_gaps_or_missing_samples_fail_closed(self):
        cases = [
            NOW[:2],  # duas janelas
            [NOW[0],window(2,pps=20000,remotes=75),window(4,pps=20000,remotes=75)],
            [NOW[0],window(1,pps=20000,remotes=75,minutes=4),NOW[2]],
        ]
        for current in cases:
            with self.subTest(current=current):
                r=ae.correlate(current,HIST,local_ip="45.238.171.3",
                               counter_multiplier=100,policy=POLICY,edge_dedup_confirmed=True)
                self.assertEqual(r["status"],"insufficient_data")
                self.assertFalse(r["telegram_allowed"])
        r=ae.correlate(NOW,HIST[:11],local_ip="45.238.171.3",
                       counter_multiplier=100,policy=POLICY,edge_dedup_confirmed=True)
        self.assertEqual(r["status"],"insufficient_data")
        r=ae.correlate(NOW,HIST,local_ip="45.238.171.3",
                       counter_multiplier=None,policy=POLICY,edge_dedup_confirmed=True)
        self.assertEqual(r["status"],"insufficient_data")

    def test_no_strict_huawei_edge_fail_closed(self):
        r = ae.correlate(NOW, HIST, local_ip="45.238.171.3",
                         counter_multiplier=100, policy=POLICY)
        self.assertEqual(r["status"], "insufficient_data")
        self.assertFalse(r["edge_direction_verified"])
        self.assertTrue(any("contagem dupla" in x for x in r["reasons"]))
        self.assertFalse(r["telegram_allowed"])

    def test_invalid_counter_and_policy_rejected(self):
        for bad in (float("nan"),float("inf"),-1):
            with self.subTest(bad=bad):
                row=window(0,pps=1)
                row["packets"]=bad
                with self.assertRaises(ValueError):
                    ae.metrics(row)
        with self.assertRaises(ValueError):
            ae.correlate(NOW,HIST,local_ip="1.2.3.4 or any",counter_multiplier=100,edge_dedup_confirmed=True)
        for bad in ({"min_pps":1}, dict(POLICY, min_pps=-3),
                    dict(POLICY, pps_over_baseline_p95=1)):
            with self.assertRaises(ValueError):
                ae.validate_policy(bad)

    def test_read_only_sql_exact_cardinality_and_bound_identifiers(self):
        class Cursor:
            def __init__(self):
                self.calls=[]
            def execute(self, sql, args):
                self.calls.append((sql, args))
            def fetchall(self):
                if "FROM orby_flow_agg_minute" in self.calls[-1][0]:
                    return [(T, 5)]
                return [(T, 2000, 100000, 50, 17, 4, 5)]
        cur=Cursor()
        db=Mock();db.cursor.return_value=cur
        got=ae.fetch_windows(db,"huawei","in","dedicated","45.238.171.3",
                             "tcp",T,T+timedelta(minutes=5))
        self.assertEqual(got[0]["observed_minutes"],5)
        self.assertEqual(got[0]["remotes"],17)
        self.assertEqual(got[0]["source_visible_minutes"],5)
        self.assertEqual(len(cur.calls),2)
        for sql,args in cur.calls:
            self.assertIn("max_statement_time",sql)
            self.assertIn("SELECT",sql)
            self.assertNotIn("INSERT",sql)
            self.assertNotIn("DELETE",sql)
            self.assertNotIn("45.238.171.3",sql)
        detail = next((sql,args) for sql,args in cur.calls if "FROM orby_flow_minute" in sql)
        self.assertEqual(detail[1][3],"45.238.171.3")
        self.assertIn("FORCE INDEX (ix_flow_local_time)",detail[0])
        self.assertIn("COUNT(DISTINCT remote_ip)",ae.SQL_5M)

    def test_mariadb_timeout_splits_detail_without_losing_windows(self):
        class Cursor:
            def __init__(self):
                self.calls=[]
            def execute(self, sql, args):
                self.calls.append((sql, args))
                if ("FROM orby_flow_minute" in sql and
                        args[-1]-args[-2] > timedelta(minutes=5)):
                    raise RuntimeError(1969, "Query execution was interrupted")
            def fetchall(self):
                sql,args=self.calls[-1]
                if "FROM orby_flow_agg_minute" in sql:
                    return [(T,5),(T+timedelta(minutes=5),5)]
                return [(args[-2],10000,125000,30,3,2,5)]
        cur=Cursor()
        db=Mock();db.cursor.return_value=cur
        got=ae.fetch_windows(db,"huawei","out","dedicated","45.238.171.3",
                             "tcp",T,T+timedelta(minutes=10))
        self.assertEqual(len(got),2)
        self.assertEqual([v["bucket_utc"] for v in got],
                         [T,T+timedelta(minutes=5)])
        self.assertTrue(any("FROM orby_flow_minute" in sql and
                            args[-1]-args[-2] == timedelta(minutes=10)
                            for sql,args in cur.calls))
        self.assertEqual(len([sql for sql,args in cur.calls
                              if "FROM orby_flow_minute" in sql]),3)

    def test_mariadb_timeout_splits_global_query(self):
        class Cursor:
            def __init__(self):
                self.calls=[]
            def execute(self, sql, args):
                self.calls.append((sql,args))
                if ("FROM orby_flow_agg_minute" in sql and
                        args[-1]-args[-2] > timedelta(minutes=5)):
                    raise RuntimeError(1969, "Query execution was interrupted")
            def fetchall(self):
                sql,args=self.calls[-1]
                if "FROM orby_flow_agg_minute" in sql:
                    return [(args[-2],5)]
                return [(args[-2],10000,125000,30,3,2,5),
                        (args[-2]+timedelta(minutes=5),10000,125000,30,3,2,5)]
        cur=Cursor()
        db=Mock();db.cursor.return_value=cur
        got=ae.fetch_windows(db,"huawei","in","dedicated","45.238.171.3",
                             "tcp",T,T+timedelta(minutes=10))
        self.assertEqual(len(got),2)
        self.assertEqual([w["observed_minutes"] for w in got],[5,5])

    def test_timeout_on_five_minutes_fails_without_partial_evidence(self):
        class Cursor:
            def execute(self, sql, args):
                if "FROM orby_flow_minute" in sql:
                    raise RuntimeError(1969, "max_statement_time exceeded")
            def fetchall(self):
                return [(T,5)]
        db=Mock();db.cursor.return_value=Cursor()
        with self.assertRaisesRegex(RuntimeError,"5 minutos"):
            ae.fetch_windows(db,"huawei","in","dedicated","45.238.171.3",
                             "tcp",T,T+timedelta(minutes=5))

    def test_non_timeout_database_exception_propagates(self):
        class Cursor:
            def execute(self, sql, args):
                raise RuntimeError(1146, "table missing")
        db=Mock();db.cursor.return_value=Cursor()
        with self.assertRaisesRegex(RuntimeError,"1146"):
            ae.fetch_windows(db,"huawei","in","dedicated","45.238.171.3",
                             "tcp",T,T+timedelta(minutes=5))

    def test_f4_flag_metric_is_not_syn_packet_counter(self):
        src=(ROOT/"src/fmn_filters/flow_rollup.py").read_text()
        self.assertIn('event.tcp_flags == "S"',src)
        f4=(ROOT/"src/fmn_filters/bidir_detector.py").read_text()
        self.assertIn("syn_ratio_is_packet_flag_count",f4)
        self.assertIn("syn_ratio_kind",f4)
        msg=(ROOT/"src/fmn_filters/notify_telegram.py").read_text()
        self.assertIn("não SYN pps",msg)
        self.assertIn("Anomalia recebida (F4)",msg)
        self.assertNotIn('extra.append("%d%% SYN"',msg)

    def test_no_auto_alerts_and_no_mitigation(self):
        text=(ROOT/"src/fmn_filters/attack_evidence.py").read_text()
        self.assertIn('"telegram_allowed": False',text)
        self.assertIn('"mitigation_allowed": False',text)
        self.assertNotIn("telegram.send(",text)
        self.assertNotIn("db.commit(",text)
        self.assertNotIn("INSERT INTO",text)


if __name__=="__main__":
    unittest.main()
