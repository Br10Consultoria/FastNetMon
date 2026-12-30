import importlib.util
from datetime import datetime, timedelta
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock


def load(name):
    spec = importlib.util.spec_from_file_location(name,Path(__file__).resolve().parents[1]/"scripts"/(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Pilot(unittest.TestCase):
    def setUp(self):
        m = self.m = load("pilot-center")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        m.STAGE = base/"new"
        m.BACKUP = base/"backup"
        self.folder = base/"staging"
        self.folder.mkdir()
        m.ui.DROP = base/"admin.conf"
        m.ui.DROP.write_bytes(m.OLD)
        m.ui.ctl = Mock()
        m.review.running = Mock()
        m.ui.observer = Mock(return_value="token")
        m.ui.command = Mock(return_value=b"302")

    def test_rollback(self):
        m=self.m
        m.publish(self.folder,"token")
        self.assertEqual(m.ui.regular(m.ui.DROP)[0],m.NEW)
        self.assertIn(b"SAMPLING_HUAWEI=1024",m.NEW)
        m.restore()
        self.assertEqual(m.ui.regular(m.ui.DROP)[0],m.OLD)
        self.assertEqual([call.args for call in m.ui.ctl.call_args_list],
                         [("daemon-reload",),("restart","orbymon-admin.service")]*2)

    def test_protected_route(self):
        m=self.m
        m.ui.command.return_value=b"200"
        with self.assertRaises(m.ui.Stop):
            m.publish(self.folder,"token")
        self.assertEqual(m.ui.regular(m.ui.DROP)[0],m.OLD)

    def test_history(self):
        report=load("pilot-observation-report")
        first=datetime(2026,12,29,20,20)
        lines=[]
        for n in range(11520):
            count=sum(1 for day in range(1,8) for delta in range(-10,11) if n+delta>=day*1440)
            lines.append(f"SOC UTC={first+timedelta(minutes=n):%Y-%m-%dT%H:%M} ciclo={n+1} "
                         f"equivalentes=18/18 com_fluxo=12 sem_limite={[36] if count<40 else []} "
                         f"historico=36={count}/147 sequencias=[]")
        self.assertFalse(report.inspect(lines[:1137]))
        self.assertTrue(report.inspect(lines))
        for batch in (lines[1:3],lines[:1]+lines[2:4],["SOC interrompido."],[]):
            with self.assertRaises(ValueError):
                report.inspect(batch)
