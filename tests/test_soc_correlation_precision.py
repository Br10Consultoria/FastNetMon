import unittest

from datetime import datetime,timedelta

from fmn_filters.attack_correlation import scan_matches_incident


class Tests(unittest.TestCase):

    def setUp(self):

        self.end = datetime(2026,12,27,21,10)

        self.key = {
            "start":self.end-timedelta(minutes=10),
            "end":self.end
        }

    def row(self,kind,target,at=None):

        return (
            at or self.end,
            kind,
            str(target),
            30,10,100
        )

    def test_ssh_not_rdp(self):

        self.assertFalse(
            scan_matches_incident(
                self.row("horizontal",22),
                self.key,3389
            )
        )

    def test_telnet_not_https(self):

        self.assertFalse(
            scan_matches_incident(
                self.row("horizontal",23),
                self.key,443
            )
        )

    def test_same_service_and_window(self):

        self.assertTrue(
            scan_matches_incident(
                self.row("horizontal",3389),
                self.key,3389
            )
        )

    def test_old_window(self):

        self.assertFalse(
            scan_matches_incident(
                self.row(
                    "horizontal",3389,
                    self.end-timedelta(minutes=20)
                ),
                self.key,3389
            )
        )

    def test_future_non_overlapping_window(self):

        self.assertFalse(
            scan_matches_incident(
                self.row(
                    "horizontal",3389,
                    self.end+timedelta(minutes=10)
                ),
                self.key,3389
            )
        )

    def test_vertical_no_specific_port(self):

        self.assertFalse(
            scan_matches_incident(
                self.row("vertical","192.0.2.10"),
                self.key,3389
            )
        )

    def test_policy_is_not_scan(self):

        self.assertFalse(
            scan_matches_incident(
                self.row("firewall",22),
                self.key,22
            )
        )

    def test_generic_incident(self):

        self.assertTrue(
            scan_matches_incident(
                self.row("vertical","192.0.2.10"),
                self.key,0
            )
        )


if __name__=="__main__":
    unittest.main()
