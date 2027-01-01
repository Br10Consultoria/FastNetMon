from pathlib import Path
import runpy
import unittest
from unittest.mock import MagicMock, patch

release = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/pilot-release-f2.py'))['release']


class ReleaseTests(unittest.TestCase):
    def simulate(self, *, apply=True, covered=True, late=False, existing=False):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [(1, 1), (1,) if existing else None, None]
        self.commands = []
        cur.execute.side_effect = lambda sql, *args: self.commands.append(sql)
        g = release.__globals__
        def compare(c, items, guard, detached):
            if detached and late:
                raise RuntimeError('late')
        with patch.dict(g, manifest=lambda folder: [], compare=compare), \
             patch.dict(g['A'], metadata=lambda c: 'ddl', plan=MagicMock()), \
             patch.dict(g['C'], audit=lambda db, kind: covered), \
             patch('shutil.disk_usage', return_value=MagicMock(free=123)):
            release(db, lambda: None, apply)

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
