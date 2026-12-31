from pathlib import Path
import runpy
from unittest import TestCase

p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-f2-f4-review.py"))
row = ["192.0.2.1","192.0.2.2","tcp",443,16,334,1,"","",1,2,"A","B","BR","US",None,-1.234568,1,2,1,64,1]


class Projection(TestCase):
    def test_rounding_additive(self):
        part = row.copy()
        part[16] = -1.2345675
        r = p["assess"]("F2",[row[:-3]+[2,128,2]],[part,part])
        self.assertEqual(r["arredondadas"],1)
        self.assertEqual(r["contadores"]+r["atributos"],0)
        self.assertEqual(p["assess"]("F2",[row],[part,part])["contadores"],1)
        self.assertIsNone(p["assess"]("F2",[],[part]))

    def test_missing_and_variants(self):
        part = row.copy()
        part[16] = -1.2345676
        self.assertEqual(p["assess"]("F2",[row],[part,row])["atributos"],1)
        part[3] = 53
        self.assertEqual(p["assess"]("F2",[row],[part])["so_ch"],1)
        self.assertEqual(p["assess"]("F2",[row,row],[row])["repetidas_maria"],1)

    def test_pool(self):
        flow = ["out","pool","192.0.2.2","100.64.0.1","2001:db8::1","udp",0,53,16,334,"A",2,100,0,0,1]
        other = flow.copy()
        other[10] = "B"
        self.assertEqual(p["assess"]("F4",[flow],[other])["atributos"],1)
