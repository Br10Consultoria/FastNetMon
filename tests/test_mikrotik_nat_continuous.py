import os,time,unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from fmn_filters import mikrotik_nat_continuous as c,mikrotik_nat as n
class Tests(unittest.TestCase):
    def test_oldest_first_and_cutoff(self):
        now=time.time()
        with TemporaryDirectory() as tmp:
            paths=[]
            for i,age in enumerate((500,200,90,10)):
                p=Path(tmp)/("nfcapd.202612041400%02d"%i);p.write_bytes(b"test")
                os.utime(p,(now-age,now-age));paths.append(p)
            q,large,changed,latest=c.queue(tmp,{},now-300,now)
            self.assertEqual([p for _,p in q],paths[1:3])
            self.assertEqual((large,changed),([],[]))
            self.assertAlmostEqual(latest,now-90,places=3)
            done={paths[1].name:n.identity(paths[1],paths[1].stat())}
            self.assertEqual([p for _,p in c.queue(tmp,done,now-300,now)[0]],[paths[2]])
            paths[1].write_bytes(b"changed")
            os.utime(paths[1],(now-200,now-200))
            self.assertEqual(c.queue(tmp,done,now-300,now)[2],[paths[1].name])
