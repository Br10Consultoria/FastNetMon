"""Filtros combinados: montagem sem shell, macros preservadas e validacao."""
import unittest

from fmn_filters.filter_builder import compose
from fmn_filters.notify_telegram import Settings, is_c2_event


class CombinedFilterTests(unittest.TestCase):
    def test_and_macro_ports_flags(self):
        expr = compose({"ui_scope": "outgoing", "ui_proto": "tcp",
                        "ui_dports": "22,23,2323", "ui_flags": "syn"})
        self.assertIn("@src_rede", expr)
        self.assertIn("proto tcp", expr)
        self.assertIn("dst port in [22 23 2323]", expr)
        self.assertIn("not flags AFRPU", expr)

    def test_or_existing_and_not(self):
        expr = compose({"ui_dst": "203.0.113.0/24", "ui_proto": "udp",
                        "ui_join": "or", "ui_negate": "1"},
                       "src ip 198.51.100.1")
        self.assertEqual(expr, "(src ip 198.51.100.1) or (not (dst net 203.0.113.0/24 and proto udp))")

    def test_ip_port_and_flow_limits(self):
        expr = compose({"ui_src": "192.0.2.15", "ui_sports": "443 443 53",
                        "ui_inif": "334", "ui_bytes_min": "1048576",
                        "ui_packets_min": "2"})
        for token in ("src ip 192.0.2.15", "src port in [443 53]",
                      "in if 334", "bytes > 1048576", "packets > 2"):
            self.assertIn(token, expr)

    def test_asn_icmp_duration_and_maxima(self):
        expr = compose({"ui_proto": "icmp", "ui_src_asn": "64500",
                        "ui_dst_asn": "15169", "ui_icmp_type": "8",
                        "ui_icmp_code": "0", "ui_duration_min": "300",
                        "ui_bytes_max": "4096", "ui_packets_max": "100"})
        for part in ("src as 64500", "dst as 15169",
                     "icmp-type 8", "icmp-code 0",
                     "duration > 300", "bytes < 4096", "packets < 100"):
            self.assertIn(part, expr)

    def test_reject_bad_inputs(self):
        for criteria in (
            {}, {"ui_src": "198.51.100.999"}, {"ui_sports": "-1"},
            {"ui_sports": "65536"}, {"ui_dports": "1;touch x"},
            {"ui_proto": "udp", "ui_flags": "syn"},
            {"ui_proto": "icmp", "ui_dports": "443"},
            {"ui_inif": "none"}, {"ui_bytes_min": "-1"},
            {"ui_scope": "invalid"}, {"ui_dst": "203.0.113.0/33"},
            {"ui_proto": "tcp", "ui_icmp_type": "8"},
            {"ui_proto": "icmp", "ui_icmp_type": "999"},
            {"ui_src_asn": "4294967296"}, {"ui_dst_asn": "0"},
            {"ui_duration_min": "-1"}, {"ui_bytes_max": "NaN"},
        ):
            with self.subTest(criteria=criteria), self.assertRaises(ValueError):
                compose(criteria)

    def test_max_length(self):
        with self.assertRaises(ValueError):
            compose({"ui_proto": "tcp"}, existing="x" * 4001)


class C2NotificationTests(unittest.TestCase):
    def test_c2_notifications_are_opt_in(self):
        env = {"TELEGRAM_BOT_TOKEN": "123:abcdefghijklmnopqrstuvwx123456",
               "TELEGRAM_CHAT_IDS": "-100111"}
        self.assertFalse(Settings.from_env(env).notify_c2_events)
        self.assertTrue(Settings.from_env(dict(env, ORBYMON_NOTIFY_C2_EVENTS="1")).notify_c2_events)

    def test_indicators_dont_turn_into_attacks(self):
        self.assertTrue(is_c2_event({"detection": "c2", "rule_name": "outbound"}))
        self.assertTrue(is_c2_event({"detection": "flow", "rule_name": "C2/botnet: botnet.cl"}))
        self.assertFalse(is_c2_event({"detection": "flow", "rule_name": "SYN flood"}))
        self.assertFalse(is_c2_event({"detection": "nat", "rule_name": "NAT porta"}))


if __name__ == "__main__":
    unittest.main()
