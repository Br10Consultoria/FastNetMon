import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from ipaddress import ip_network
from fmn_filters import scan_watch as sw


class ScanWatchTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {"source": "huawei", "observation_ifindexes": {"in": [175], "out": [188]}}
        self.nets = [(ip_network("201.130.30.0/23"), "AS61793"),
                     (ip_network("2804:1968:8000::/33"), "AS61793")]
        self.end = datetime(2026, 12, 3, 16, 20)
        self.begin = self.end - timedelta(minutes=10)

    def row(self, dst="201.130.30.1", port=22, count=1, **kw):
        return dict(src_ip="203.0.113.1", dst_ip=dst, dst_port=port, input_if=175,
                    output_if=181, records=count, first=self.begin, last=self.begin, **kw)

    def test_horizontal_distinct_not_records(self):
        rows = [self.row("201.130.30.%d" % i) for i in range(1, 6)]
        result = sw.findings(sw.annotate(rows + rows[:1], self.nets, "in"), "in")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["destinations"], 5)
        self.assertEqual(result[0]["records"], 6)
        self.assertEqual(result[0]["target_key"], "22")
        self.assertFalse(sw.findings(sw.annotate([self.row(count=9999)], self.nets, "in"), "in"))

    def test_vertical_ipv6_and_no_unmonitored(self):
        rows = [self.row("2804:1968:8000::1", port=p) for p in range(21, 29)]
        self.assertEqual(sw.findings(sw.annotate(rows, self.nets, "in"), "in")[0]["kind"], "vertical")
        self.assertFalse(sw.findings(sw.annotate([self.row("192.0.2.%d" % i) for i in range(1, 9)], self.nets, "in"), "in"))

    def test_direction_and_parameters(self):
        sql, params = sw.query(self.cfg, self.nets, self.begin, self.end, "out",
                               automatic=False, source_ip="201.130.30.235", port=22)
        self.assertIn("output_if IN", sql)
        self.assertIn("src_ip=%s", sql)
        self.assertIn("LENGTH(INET6_ATON(src_ip))", sql)
        self.assertEqual(params[:4], (self.begin, self.end, 1, 188))
        self.assertEqual(params[-3:], ("201.130.30.235", 22, sw.MAX_ROWS+1))
        with self.assertRaises(ValueError):
            sw.query(self.cfg, self.nets, self.begin, self.end, "out", automatic=False)
        with self.assertRaises(ValueError):
            sw.query(self.cfg, self.nets, self.begin, self.end, "out", port=0)

    def test_closed_window(self):
        self.assertEqual(sw.closed_end(datetime(2026,12,3,16,23,40,tzinfo=timezone.utc)), self.end)
        self.assertEqual(sw.closed_end(datetime(2026,12,3,16,22,59,tzinfo=timezone.utc)), self.begin)

    def test_networks_keeps_customer_ownership(self):
        cfg = {**self.cfg, "own_asn_prefixes": [{"asn": 61793, "cidrs": ["201.130.30.0/23"]}],
               "transit_customers": [{"name":"Cliente", "asn": 61793, "cidrs":["201.130.28.0/23"]}]}
        nets = sw.networks(cfg, {"protected_cidrs":["201.130.30.0/23"]})
        self.assertEqual(nets[0][1], "Rede própria / AS61793")
        self.assertEqual(nets[1][1], "Cliente / AS61793")

    def test_dry_run_no_writes(self):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        cur.fetchall.return_value = []
        sw.run(db, self.cfg, {"protected_cidrs": ["201.130.30.0/23"]}, end=self.end, dry_run=True)
        self.assertEqual(cur.execute.call_count, 2)
        db.commit.assert_not_called()

    def test_failure_no_partial_window(self):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        cur.fetchall.side_effect = RuntimeError("query failed")
        with self.assertRaises(RuntimeError):
            sw.run(db, self.cfg, {"protected_cidrs":["201.130.30.0/23"]}, end=self.end)
        db.rollback.assert_called_once()
        db.commit.assert_not_called()
