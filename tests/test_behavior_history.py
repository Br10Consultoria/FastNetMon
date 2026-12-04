import unittest,json
from datetime import datetime,timedelta
from fmn_filters import behavior_history as h,behavior_long as long
class Tests(unittest.TestCase):
    def test_unique_across_hours(self):
        rows=[]
        for i in range(3):
            for j in range(24):
                rows.append(["tcp","out","Cliente","192.0.2.1","198.51.100.%d"%j,9200,i*6+j%2,1])
        r=h.analyze(rows,6,(5,12))
        self.assertEqual(len(r),1)
        self.assertEqual((r[0]["peers"],r[0]["records"],r[0]["active_hours"]),(24,72,3))
        self.assertFalse(r[0]["low_volume"])
        self.assertFalse(h.analyze(rows,24,(5,12)))
    def test_compact_preserves_records(self):
        r=dict(network="Cliente",src_ip="192.0.2.1",dst_ip="198.51.100.1",dst_port=9200,slice=1,records=2)
        self.assertEqual(h.compact([r,r],"tcp","out"),[["tcp","out","Cliente","192.0.2.1","198.51.100.1",9200,1,4]])
    def test_coverage_and_policy(self):
        from unittest.mock import MagicMock
        cur=MagicMock();end=datetime(2026,12,4,12)
        cur.fetchall.return_value=[(end,"a",5,12,0,0)]
        cur.fetchone.return_value=(end,)
        self.assertEqual(h.load(cur,end,6)[:2],("warming",1))
        cur.fetchone.return_value=(end-timedelta(hours=10),)
        self.assertEqual(h.load(cur,end,6)[0],"gap")
        cur.fetchall.return_value=[(end-timedelta(hours=i),str(i),5,12,0,0) for i in range(6)]
        self.assertEqual(h.load(cur,end,6)[0],"policy")
        cur.fetchall.return_value=[(end-timedelta(hours=i),"a",5,12,40000,80) for i in range(6)]
        self.assertEqual(h.load(cur,end,6)[0],"limit")
    def test_chunk_integrity(self):
        from unittest.mock import MagicMock
        cur=MagicMock();end=datetime(2026,12,4,12)
        meta=[(end-timedelta(hours=i),"a",5,12,1,1) for i in range(6)]
        row=["tcp","out","Cliente","192.0.2.1","198.51.100.1",9200,1,1]
        chunks=[(r[0],0,json.dumps([row])) for r in meta]
        cur.fetchall.side_effect=[meta,chunks]
        self.assertEqual(h.load(cur,end,6)[:3],("complete",6,[row]*6))
        cur.fetchall.side_effect=[meta,chunks[:-1]]
        with self.assertRaises(RuntimeError): h.load(cur,end,6)
    def test_dry_run_no_write(self):
        from unittest.mock import MagicMock,patch
        db=MagicMock()
        with patch.object(long.hist,"load",return_value=("warming",1,[],None,"startup")):
            self.assertEqual(long.run(db,end=datetime(2026,12,4,12),dry_run=True),[(6,"warming",1,0),(24,"warming",1,0)])
        db.commit.assert_not_called()
        db.cursor.return_value.__enter__.return_value.execute.assert_not_called()

    def test_oversized_snapshot_keeps_metadata_only(self):
        from unittest.mock import MagicMock
        cur=MagicMock()
        h.write_snapshot(cur,datetime(2026,12,4,12),[],"a",5,12,row_count=h.MAX_ROWS+1)
        calls=cur.execute.call_args_list
        self.assertFalse(any("INSERT INTO orby_behavior_chunks" in c.args[0] for c in calls))
        meta=next(c.args[1] for c in calls if "INSERT INTO orby_behavior_snapshots" in c.args[0])
        self.assertEqual(meta[-2:],(h.MAX_ROWS+1,0))
