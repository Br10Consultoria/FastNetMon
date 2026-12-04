import json,tempfile,unittest
from pathlib import Path
from fmn_filters.health import check_mikrotik_nat,OK,WARN,CRIT,UNKNOWN
class Tests(unittest.TestCase):
    def test_states(self):
        active=lambda args:"LoadState=loaded\nActiveState=active\nUnitFileState=enabled"
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"status.json"
            p.write_text(json.dumps(dict(state="running",updated_at=1000,pending=1,oldest_age_seconds=90)))
            self.assertEqual(check_mikrotik_nat(active,1010,p)["status"],OK)
            self.assertEqual(check_mikrotik_nat(active,1200,p)["status"],WARN)
            self.assertEqual(check_mikrotik_nat(active,1310,p)["status"],CRIT)
            self.assertEqual(check_mikrotik_nat(lambda a:"LoadState=loaded\nActiveState=failed\nUnitFileState=enabled",1010,p)["status"],CRIT)
            self.assertEqual(check_mikrotik_nat(lambda a:"LoadState=not-found",1010,p)["status"],UNKNOWN)
