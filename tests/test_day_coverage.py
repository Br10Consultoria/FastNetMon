import runpy
from datetime import timedelta
from pathlib import Path
from unittest import TestCase

p = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/pilot-day-coverage.py"))


class DayCoverage(TestCase):
    def test_file(self):
        begin = p["START"]
        end = begin+timedelta(seconds=30)
        name = p["filename"](begin)
        self.assertEqual(name,"nfcapd.20261228210000")
        token = "pairs:huawei:"+name+":10:20"
        row = (name,10,20,token,"delivered",2,1,'{"2026-12-29 00:00:00":[1,2,3,4,5,6]}',1)
        wanted,missing,bad = p["expected"]("f2",[row],begin,end)
        self.assertEqual((missing,bad,len(wanted)),(0,0,1))
        for i,v in ((3,"wrong"),(4,"pending"),(5,1),(6,0),(7,None),(8,None)):
            _,missing,bad = p["expected"]("f2",[row[:i]+(v,)+row[i+1:]],begin,end)
            self.assertTrue(bad or missing)

    def test_no_compensation(self):
        wanted = {("stamp","A"):(1,2,3,4),("stamp","B"):(1,2,3,5)}
        rows = [["stamp","A","1","2","3","5"],["stamp","B",1,2,3,4]]
        self.assertEqual(p["compare"](wanted,rows),(0,0,2))
        self.assertEqual(p["compare"](wanted,rows[:1]),(1,0,1))
        with self.assertRaises(ValueError):
            p["compare"](wanted,rows*2)
