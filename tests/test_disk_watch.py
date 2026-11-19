"""Disco cheio: alerta independente de MariaDB, sem duplicar avisos."""
from pathlib import Path
import tempfile
import unittest

from fmn_filters import disk_watch as d
from fmn_filters import health as h


class DiskWatchTests(unittest.TestCase):
    def test_two_warning_checks_critical_immediately(self):
        state = {}
        s, event = d.advance(state, h.WARN, 100)
        self.assertIsNone(event)
        s, event = d.advance(s, h.WARN, 220)
        self.assertEqual(event, "problem")
        s["notified"], s["notified_at"] = h.WARN, 220
        s, event = d.advance(s, h.WARN, 340)
        self.assertIsNone(event)
        s, event = d.advance(s, h.CRIT, 460)
        self.assertEqual(event, "problem")
        s["notified"], s["notified_at"] = h.CRIT, 460
        s, event = d.advance(s, h.CRIT, 580)
        self.assertIsNone(event)
        s, event = d.advance(s, h.CRIT, 460 + d.REMIND_AFTER_SECONDS)
        self.assertEqual(event, "reminder")

    def test_recovery_requires_stability(self):
        st = {"level": h.CRIT, "runs": 30,
              "notified": h.CRIT, "notified_at": 100}
        st, evt = d.advance(st, h.OK, 200)
        self.assertIsNone(evt)
        st, evt = d.advance(st, h.OK, 320)
        self.assertEqual(evt, "recovered")

    def test_unsent_alert_retries(self):
        s, event = d.advance({}, h.CRIT, 100)
        self.assertEqual(event, "problem")
        s, event = d.advance(s, h.CRIT, 220)
        self.assertEqual(event, "problem")

    def test_state_persisted_outside_full_filesystem(self):
        with tempfile.TemporaryDirectory() as td:
            statepath = Path(td) / "state.json"
            src = {"level": h.WARN, "runs": 2,
                   "notified": h.WARN, "notified_at": 123}
            d.write_state(src, statepath)
            self.assertEqual(d.read_state(statepath), src)
            self.assertEqual(statepath.stat().st_mode & 0o777, 0o600)

    def test_message_escapes_tags_and_host(self):
        items = [h.item("disk:/", "Disco /", h.CRIT, "95% usado")]
        msg = d.make_message("problem", items[0], items, site="<POP>&")
        self.assertIn("&lt;POP&gt;&amp;", msg)
        self.assertIn("95% usado", msg)
        self.assertIn("DISCO CRITICO", msg)

    def test_telegram_error_safe_diagnostic(self):
        self.assertEqual(
            d.safe_error_reason(RuntimeError("Telegram recusou: Bad Request: chat not found")),
            "Telegram: chat ID nao encontrado")
        self.assertIn("DNS", d.safe_error_reason(
            RuntimeError("sem acesso a api.telegram.org: <token nao deve aparecer>")))
        self.assertEqual(d.safe_error_reason(RuntimeError("desconhecido SUPER-SEGREDO")),
                         "RuntimeError")


    def test_source_unit_does_not_depend_on_mariadb(self):
        root = Path(__file__).resolve().parent.parent
        unit = (root / "deploy/systemd/orbymon-disk-watch.service").read_text()
        script = (root / "scripts/setup-disk-watch.sh").read_text()
        self.assertIn("RuntimeDirectory=orbymon-disk-watch", unit)
        self.assertIn("RuntimeDirectoryPreserve=yes", unit)
        self.assertNotIn("mariadb.service", unit)
        self.assertIn("ORBYMON_DISK_ALERTS_EXTERNAL=1", script)


if __name__ == "__main__":
    unittest.main()
