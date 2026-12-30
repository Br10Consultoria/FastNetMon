import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock


class ReviewTests(unittest.TestCase):
    def setUp(self):
        script = Path(__file__).resolve().parents[1] / "scripts/pilot-ui-review.py"
        spec = importlib.util.spec_from_file_location("review", script)
        r = self.review = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(r)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        r.BACKUP = root / "backup"
        r.NEXT = root / "next"
        self.folder = root / "stage"
        self.folder.mkdir()
        r.ui.DROP = root / "admin.conf"
        r.ui.DROP.write_bytes(r.ui.CONFIG)
        r.ui.ctl = Mock()
        r.running = Mock()
        r.ui.observer = Mock(return_value="first")
        self.config = r.UPDATED + b"Environment=ORBYMON_SAMPLING_HUAWEI=1024\n"
        self.assertIn(b"/opt/orbyflow-ui-e0032b4/fmn_filters:", self.config)

    def test_manual(self):
        r = self.review
        r.publish(self.folder, self.config, "first")
        self.assertEqual(r.ui.DROP.read_bytes(), self.config)
        r.restore()
        self.assertEqual(r.ui.DROP.read_bytes(), r.ui.CONFIG)
        self.assertEqual([c.args for c in r.ui.ctl.call_args_list],
                         [("daemon-reload",),("restart","orbymon-admin.service")]*2)

    def test_login_failed(self):
        r = self.review
        r.running.side_effect = [r.ui.Stop("login"), None]
        with self.assertRaisesRegex(r.ui.Stop,"login"):
            r.publish(self.folder,self.config,"first")
        self.assertEqual(r.ui.DROP.read_bytes(),r.ui.CONFIG)
        r.running.assert_called_with(r.ui.STAGE)

    def test_preserve_local_change(self):
        r = self.review
        r.ui.DROP.write_bytes(b"local")
        with self.assertRaises(r.ui.Stop):
            r.publish(self.folder,self.config,"first")
        r.ui.ctl.assert_not_called()
        self.assertEqual(r.ui.DROP.read_bytes(),b"local")

    def test_observer_changed(self):
        r = self.review
        r.ui.observer.side_effect = ["first","other"]
        with self.assertRaises(r.ui.Stop):
            r.publish(self.folder,self.config,"first")
        self.assertEqual(r.ui.DROP.read_bytes(),r.ui.CONFIG)
