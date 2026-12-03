import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
spec=importlib.util.spec_from_file_location("geoip_config",Path(__file__).resolve().parents[1]/"scripts/geoip-config.py")
g=importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
GOOD="AccountID 123\nLicenseKey synthetic_key_123\nEditionIDs GeoLite2-ASN GeoLite2-City\n"
class RecoveryTests(unittest.TestCase):
    def test_restore_dpkg_old_and_keep_current(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"GeoIP.conf"
            p.write_text("EditionIDs GeoLite2-Country GeoLite2-City\n")
            old=p.with_name("GeoIP.conf.dpkg-old")
            old.write_text(GOOD)
            self.assertEqual(g.recover(p),"GeoIP.conf.dpkg-old")
            self.assertEqual(p.read_text(),GOOD)
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
            old.write_text(GOOD.replace("123\n","456\n"))
            self.assertEqual(g.recover(p),"atual")
            self.assertEqual(p.read_text(),GOOD)
    def test_preserved_and_no_placeholder(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"GeoIP.conf"
            p.write_text(GOOD.replace("synthetic_key_123","YOUR_LICENSE_KEY"))
            self.assertFalse(g.valid(p))
            self.assertIsNone(g.recover(p))
            b=p.with_name("GeoIP.conf.orbyflow-preserved")
            b.write_text(GOOD)
            self.assertEqual(g.recover(p),b.name)
