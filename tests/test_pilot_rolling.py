import tempfile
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

    def test_managed_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'retention.env'
            target = path.parent/'managed'/path.name
            target.parent.mkdir()
            target.write_text("ORBYMON_LOG_RETENTION_DAYS='15'\nORBYMON_FLOW_RETENTION_DAYS='7'\n")
            target.chmod(0o640)
            path.symlink_to(target)
            snap = rolling['read_config'](path)
            rolling['update_config'](path, snap, rolling['retention'](snap[2]))
            self.assertEqual(path.readlink(), target)
            self.assertEqual(path.read_text(), "ORBYMON_LOG_RETENTION_DAYS=2\nORBYMON_FLOW_RETENTION_DAYS='7'\n")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)
            with self.assertRaises(RuntimeError):
                rolling['update_config'](path, snap, '')

    def test_unexpected_link(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'retention.env'
            other = path.parent/'other'
            other.write_text('untouched')
            path.symlink_to(other)
            with self.assertRaises(RuntimeError):
                rolling['read_config'](path)
            path.unlink()
            path.symlink_to('managed/retention.env')
            with self.assertRaises(RuntimeError):
                rolling['read_config'](path)
            (path.parent/'managed').mkdir()
            (path.parent/'managed'/path.name).symlink_to(other)
            with self.assertRaises(OSError):
                rolling['read_config'](path)
            self.assertEqual(other.read_text(), 'untouched')
