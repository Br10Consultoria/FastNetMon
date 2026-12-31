from pathlib import Path
import runpy
from unittest import TestCase

p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-traffic-shadow.py"))
row = [64512,"BR",64513,"US","tcp",443,"Nome privado",2,100,1]


class TrafficShadow(TestCase):
    def test_additive(self):
        report, ok = p["compare"]([row[:7]+[4,200,2]], [row, row])
        self.assertTrue(ok)
        self.assertNotIn(row[6], report)
        self.assertFalse(p["compare"]([row],[row,row])[1])

    def test_metadata(self):
        for i in (1, 6):
            other = row.copy()
            other[i] = "ZZ"
            report, ok = p["compare"]([row],[other])
            self.assertFalse(ok)
            self.assertIn("exclusivos=0/0", report)

    def test_incomplete(self):
        for ch in ([], [row]*(p["LIMIT"]+1)):
            self.assertFalse(p["compare"]([row], ch)[1])
