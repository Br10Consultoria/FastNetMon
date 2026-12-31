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


class Resume(TestCase):
    def test_original_minutes(self):
        jobs = p["schedule"](None,True)
        self.assertEqual(len(jobs),9)
        self.assertEqual([m.strftime("%F %R")+kind for m,kind in jobs],
                         ["2026-12-31 18:16F4"] +
                         ["2026-12-31 "+h+":16"+kind for h in ("14","10","06","02") for kind in ("F2","F4")])

    def test_timeout_keeps_pending(self):
        from unittest.mock import patch
        jobs = p["schedule"](None,True)
        with patch.object(p["time"],"sleep"), patch.dict(p["parity"],read=lambda *a,**k:([row],[row])):
            self.assertTrue(p["review"](None,jobs[1:2]))
            with patch.dict(p["parity"]):
                from unittest.mock import Mock
                read = Mock(side_effect=[Exception(1969),([row],[row]),Exception(1969)])
                p["parity"]["read"] = read
                self.assertFalse(p["review"](None,jobs))
                self.assertEqual(read.call_count,3)
                read.side_effect = Exception(2013)
                with self.assertRaises(Exception) as err:
                    p["review"](None,jobs)
                self.assertEqual(err.exception.args,(2013,))
