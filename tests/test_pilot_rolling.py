import runpy
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import Mock, patch

rolling = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/pilot-rolling.py'))
today = date(2027, 1, 2)
day = rolling['DAY']


class RollingTests(unittest.TestCase):
    def test_first_expired(self):
        c = Mock()
        dates = [today+i*day for i in range(-3, 5)]
        fn = rolling['maintain']
        with patch.dict(fn.__globals__, parts=Mock(side_effect=[dates, dates, dates[2:]])):
            fn(c, rolling['F2'], today, True)
        c.execute.assert_called_once_with(
            'ALTER TABLE orby_ip_pairs_minute DROP PARTITION p20261230,p20261231')

    def test_mislabeled(self):
        c = Mock()
        c.fetchall.return_value = [
            ('p20270101', "'2027-01-03'", 'RANGE COLUMNS', 'bucket_utc', None),
            ('p_future', 'MAXVALUE', 'RANGE COLUMNS', 'bucket_utc', None)]
        with self.assertRaises(RuntimeError):
            rolling['maintain'](c, rolling['F2'], today, True)
        self.assertEqual(c.execute.call_count, 1)

    def test_timer_never_resets(self):
        fn = rolling['run_db']
        reset = Mock()
        with patch.dict(fn.__globals__, preflight=Mock(), cutover=reset, parts=Mock(return_value=[])):
            with self.assertRaises(RuntimeError):
                fn(Mock(), 'rotate', today)
        reset.assert_not_called()

    def test_reapply_preserves_partitions(self):
        fn = rolling['cutover']
        c = Mock()
        with patch.dict(fn.__globals__, parts=Mock(return_value=[today])):
            fn(c, today)
        c.execute.assert_not_called()

    def test_a10_only(self):
        f = rolling['retention']
        base = "ORBYMON_FLOW_RETENTION_DAYS=7\n"
        self.assertEqual(f(base+"ORBYMON_LOG_RETENTION_DAYS='7'\n"),
                         base+"ORBYMON_LOG_RETENTION_DAYS=2\n")
        one = base+"ORBYMON_LOG_RETENTION_DAYS=1\n"
        self.assertEqual(f(one), one)
        with self.assertRaises(RuntimeError):
            f(one+one)
