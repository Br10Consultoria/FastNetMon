import unittest
from datetime import datetime,timezone
from unittest.mock import MagicMock,patch
from fmn_filters import mikrotik_security as m
def row(dst,port,proto=6,exporter="172.29.29.2"):
    return dict(exporter=exporter,export_sysid=1,private_ip="100.80.5.9",public_ip="201.130.30.172",remote_ip=dst,remote_port=port,protocol=proto,records=1,first_ms=1000,last_ms=2000,sample=[1234,5678,1000,2000])
class Tests(unittest.TestCase):
    def test_distinct_and_separate_exporters(self):
        rows=[row("8.8.8."+str(i),445) for i in range(1,21)]
        out=m.detect(rows+rows,m.DEFAULT)
        self.assertEqual(len(out),1);self.assertEqual(out[0]["destinations"],20);self.assertEqual(out[0]["records"],40)
        self.assertEqual(m.detect(rows[:10]+[row("8.8.8."+str(i),445,exporter="172.29.29.3") for i in range(11,21)],m.DEFAULT),[])
    def test_vertical_udp_smtp(self):
        r=[row("8.8.8.8",p,17) for p in m.DEFAULT["udp_ports"][:8]]
        r += [row("1.1.1."+str(i),25) for i in range(1,6)]
        r += [row("9.9.9.9",443) for _ in range(100)]
        self.assertEqual({f["kind"] for f in m.detect(r,m.DEFAULT)},{"udp_vertical","smtp25"})
    def test_window_and_gap(self):
        now=datetime(2026,12,4,19,6,45,tzinfo=timezone.utc)
        a,b=m.window(m.DEFAULT,now)
        names=m.names_for(a,b)
        self.assertEqual(names[0],"nfcapd.20261204155000")
        self.assertEqual(names[-1],"nfcapd.20261204155930")
        c=MagicMock();c.query.return_value=[]
        with patch.object(m,"scan_rows") as scan:
            result=m.analyze(c,m.DEFAULT,now,incremental=False)
            self.assertEqual(result["state"],"incomplete")
            self.assertEqual(len(result["missing"]),20)
            scan.assert_not_called()
    def test_c2_port_filter(self):
        c=MagicMock();c.query.return_value=[{"remote_ip":"8.8.8.8"}]
        idx=MagicMock();idx.lookup.return_value={("feodo","bot",4444,"")}
        with patch.object(m,"grouped",return_value=[row("8.8.8.8",443),row("8.8.8.8",4444)]) as g:
            result,n=m.threat_rows(c,{"a":{"file_id":"a"*64}},idx)
            self.assertEqual(len(result),1);self.assertEqual(result[0]["target"],"8.8.8.8:4444/6")
    def test_c2_failure_keeps_scans(self):
        c=MagicMock();now=datetime(2026,12,4,19,6,45,tzinfo=timezone.utc)
        names=m.names_for(*m.window(m.DEFAULT,now))
        done={n:dict(file_id="%064x"%i,accepted=1,records=1) for i,n in enumerate(names)}
        with patch.object(m,"manifests",return_value=done),patch.object(m,"scan_rows",return_value=[row("8.8.8."+str(i),445) for i in range(1,21)]),patch.object(m,"fresh_index",side_effect=RuntimeError):
            out=m.analyze(c,m.DEFAULT,now,incremental=False)
            self.assertEqual(out["state"],"complete");self.assertEqual(out["c2_state"],"unavailable");self.assertEqual(len(out["findings"]),1)
    def test_grouped_aliases_do_not_shadow_source_columns(self):
        c=MagicMock()
        r=row("8.8.8.8",445)
        r["observed_first_ms"]=r.pop("first_ms")
        r["observed_last_ms"]=r.pop("last_ms")
        c.query.return_value=[r]
        result=m.grouped(c,{"a":{"file_id":"a"*64}},"protocol=6",{})
        sql=c.query.call_args.args[0]
        self.assertIn("min(first_ms) AS observed_first_ms",sql)
        self.assertIn("max(last_ms) AS observed_last_ms",sql)
        self.assertNotIn(" AS first_ms,",sql)
        self.assertNotIn(" AS last_ms,",sql)
        self.assertEqual(result[0]["first_ms"],1000)
        self.assertEqual(result[0]["last_ms"],2000)
        self.assertEqual(result[0]["sample"],[1234,5678,1000,2000])
    def test_prefilter_only_immutable_sort_key(self):
        sql,args=m.group_query({"a":{"file_id":"a"*64}},*m.scan_filter(m.DEFAULT))
        self.assertIn("FINAL PREWHERE file_id IN ({f0:String}) WHERE (",sql)
        self.assertEqual(args["f0"],"a"*64)
        self.assertNotIn("remote_port",sql.split("PREWHERE ",1)[1].split(" WHERE ",1)[0])
        self.assertEqual(m.SETTINGS["optimize_move_to_prewhere"],0)
        self.assertEqual(m.SETTINGS["apply_prewhere_after_final"],0)
        self.assertEqual(m.SETTINGS["use_skip_indexes_if_final_exact_mode"],1)
        self.assertEqual(m.SETTINGS["max_execution_time"],35)
