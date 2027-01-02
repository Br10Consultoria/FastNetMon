from pathlib import Path
import runpy
import unittest
from unittest.mock import MagicMock, patch

release = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/pilot-release-f2.py'))['release']


class ReleaseTests(unittest.TestCase):
    def simulate(self, *, apply=True, covered=True, late=False, existing=False, fast=False, missing=False):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [(1, 1), (1,) if existing else None] + ([(1,) if not missing else None]*144 if fast and apply else []) + [None]
        self.commands = []
        cur.execute.side_effect = lambda sql, *args: self.commands.append(sql)
        g = release.__globals__
        self.passes = []
        def compare(c, items, guard, detached):
            self.passes.append(detached)
            if detached and late:
                raise RuntimeError('late')
        with patch.dict(g, archived_ddl=lambda: 'ddl', manifest=lambda folder: [], compare=compare), \
             patch.dict(g['A'], metadata=lambda c: 'ddl', plan=MagicMock()), \
             patch.dict(g['C'], audit=lambda db, kind: covered), \
             patch('shutil.disk_usage', return_value=MagicMock(free=123)):
            release(db, lambda: None, apply, single_pass=fast)

    def test_no_change(self):
        self.simulate(apply=False)
        self.assertFalse(any(s.startswith(('CREATE', 'ALTER', 'DROP')) for s in self.commands))
        for args in ({'existing': True}, {'covered': False}):
            with self.assertRaises(RuntimeError):
                self.simulate(**args)
            self.assertFalse(any(s.startswith(('CREATE', 'ALTER', 'DROP')) for s in self.commands))

    def test_late_write(self):
        with self.assertRaisesRegex(RuntimeError, 'late'):
            self.simulate(late=True)
        self.assertFalse(any(s.startswith('DROP') for s in self.commands))
        self.assertEqual(self.commands[-1], 'UNLOCK TABLES')

    def test_only_detached_table(self):
        self.simulate()
        self.assertEqual([s for s in self.commands if s.startswith('DROP')],
                         ['DROP TABLE orby_hold_f2_20261229'])

    def test_future_only(self):
        verify = release.__globals__['verify_structure']
        prefix = ("CREATE TABLE t (id int)\n"
                  " PARTITION `p20261229` VALUES LESS THAN ('2026-12-30') ENGINE = InnoDB,\n")
        suffix = " PARTITION `p_future` VALUES LESS THAN (MAXVALUE) ENGINE = InnoDB)"
        added = " PARTITION `p20261230` VALUES LESS THAN ('2026-12-31') ENGINE = InnoDB,\n"
        ddl = prefix + added + suffix
        verify(prefix + suffix, ddl)
        for altered in (ddl.replace('id int', 'id bigint'), ddl.replace('p20261229', 'p_old'),
                        ddl.replace('p20261230', 'p20270101'), ddl.replace('2026-12-31', '2027-01-01'),
                        ddl.replace('MAXVALUE', '0'), ddl.replace('InnoDB', 'MyISAM')):
            with self.assertRaises(RuntimeError):
                verify(prefix + suffix, altered)

    def test_single_pass(self):
        self.simulate(fast=True)
        self.assertEqual(self.passes, [True])
        self.simulate()
        self.assertEqual(self.passes, [False, True])
        self.simulate(fast=True, apply=False)
        self.assertEqual(self.passes, [False])
        for opt in ({'late':True}, {'covered':False}, {'missing':True}):
            with self.assertRaises(RuntimeError):
                self.simulate(fast=True, **opt)
            self.assertFalse(any(s.startswith('DROP') for s in self.commands))

    def test_expired_prefix(self):
        from datetime import date
        verify = release.__globals__['verify_structure']
        def ddl(days):
            return ("CREATE TABLE t (id int)\n(" + ",\n ".join(
                [f"PARTITION `p202612{d}` VALUES LESS THAN ('2026-12-{d+1}') ENGINE = InnoDB"
                 for d in days] + ["PARTITION `p_future` VALUES LESS THAN (MAXVALUE) ENGINE = InnoDB)"]))
        old = ddl(range(25, 30))
        today = date(2027, 1, 2)
        verify(old, ddl(range(26, 30)), today)
        verify(old, ddl(range(26, 31)), today)
        for new in (ddl(range(27, 30)), ddl([25, 27, 28, 29]), ddl([26, 27, 29]),
                    ddl([26, 27, 28]), ddl(range(26, 30)).replace("id int", "id bigint")):
            with self.assertRaises(RuntimeError):
                verify(old, new, today)
        with self.assertRaises(RuntimeError):
            verify(old, ddl(range(26, 30)), date(2027, 1, 1))
        with self.assertRaises(RuntimeError):
            verify(old, ddl([29]), date(2027, 1, 7))
