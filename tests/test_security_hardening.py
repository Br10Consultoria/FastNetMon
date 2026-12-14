import unittest
from datetime import datetime
from fmn_filters.netmap import parse_export, match_candidates
from fmn_filters.security_signals import correlate

EXPORT = """\
/ip firewall nat
add action=jump chain=srcnat jump-target=G src-address=100.80.5.0/24
add action=jump chain=G jump-target=H src-address=100.80.5.128/25
add action=netmap chain=H protocol=udp src-address=100.80.5.128/25 to-addresses=192.0.2.128/25 to-ports=12112-13119
add action=netmap chain=H disabled=yes protocol=udp src-address=100.80.6.128/25 to-addresses=192.0.2.128/25 to-ports=12112-13119
"""


class SecurityHardeningTests(unittest.TestCase):
    def test_netmap_host_bits_and_disabled(self):
        rules = parse_export(EXPORT)
        for port in (12112, 12487, 13119):
            self.assertEqual(match_candidates(rules, "192.0.2.145", port, "udp"), ["100.80.5.145"])
        self.assertEqual(match_candidates(rules, "192.0.2.145", 13120, "udp"), [])
        self.assertEqual(match_candidates(rules, "192.0.2.145", 12487, "tcp"), [])

    def test_unreachable_chain(self):
        rules = parse_export(EXPORT)
        self.assertEqual(match_candidates(rules[1:], "192.0.2.145", 12487, "udp"), [])

    def test_conditional_rule_rejected(self):
        rules = parse_export(EXPORT.replace("to-ports=12112-13119\n", "to-ports=12112-13119 out-interface=WAN\n"))
        with self.assertRaises(ValueError):
            match_candidates(rules, "192.0.2.145", 12487, "udp")

    def test_shared_destination_and_small_packets(self):
        t = datetime(2026, 12, 14, 14, 1)
        rows = [(t, "192.0.2.145", "198.51.100.1", "udp", 443, 181, 7, 60000000, 600000, 1),
                (t, "192.0.2.203", "198.51.100.1", "udp", 443, 181, 181, 60000000, 600000, 1)]
        result = correlate(rows, ["192.0.2.128/25"])
        self.assertEqual(result["shared_targets_total"], 1)
        self.assertEqual(result["shared_targets"][0]["origins"], 2)
        self.assertEqual(result["small_packets_total"], 2)
        self.assertEqual(result["same_interface_records"], 1)
        self.assertEqual(correlate(rows, ["192.0.2.128/25"], ["192.0.2.145/32"])["shared_targets_total"], 0)

    def test_single_origin_not_distributed(self):
        row = (datetime(2026,12,14), "192.0.2.145", "198.51.100.1", "udp", 80, 181, 7, 60000000, 600000, 1)
        self.assertEqual(correlate([row,row], ["192.0.2.128/25"])["shared_targets_total"], 0)
