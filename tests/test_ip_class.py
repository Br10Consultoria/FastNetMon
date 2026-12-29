import csv
import io
import os
import unittest
from fmn_filters import ip_class as ip, port_investigation as pi

CASES = {
    "public": ["8.8.8.8","100.63.255.255","100.128.0.0","172.15.255.255","172.32.0.0",
               "192.0.0.9","2001:4860:4860::8888","2606:4700:4700::1111"],
    "private": ["10.0.0.0","10.255.255.255","172.16.0.0","172.31.255.255","192.168.1.1","fc00::","fdff::1"],
    "shared": ["100.64.0.0","100.127.255.255"],
    "special": ["::","::1","::ffff:10.2.3.4","fe80::1","ff02::1","0.0.0.0","192.0.2.8",
                "127.0.0.1","198.18.1.1","224.0.0.1","255.255.255.255","2001:db8::1","3fff::2"],
    "invalid": ["","bad"],
}


class IpClasses(unittest.TestCase):
    def test_ranges(self):
        for kind, examples in CASES.items():
            for example in examples:
                self.assertEqual(ip.classify(example), kind, example)
        self.assertEqual(ip.classify(None), "invalid")

    def test_distinct_csv(self):
        rows = [{"src_ip":"10.0.0.1","dst_ip":"2606:4700::1","records":2},
                {"src_ip":"10.0.0.1","dst_ip":"8.8.8.8","records":3}]
        for side, count in [("src",1),("dst",2)]:
            text = pi.export({"rows":rows}, side)
            data = list(csv.DictReader(io.StringIO(text.lstrip("\ufeff")), delimiter=";"))
            self.assertEqual(len(data), count)
            self.assertEqual(sum(int(r["registros"]) for r in data), 5)
            self.assertEqual(text.count("registros"), 1)
            self.assertEqual({r["tipo"] for r in data}, {"public" if side == "dst" else "private"})

    def test_selection(self):
        form = dict(start="2025-01-01T10:00",end="2025-01-01T11:00",protocol="tcp",direction="out",
                    src_class="private",dst_class="public",src_family="4")
        from ipaddress import ip_network
        sql, vals = pi.build_query(dict(source="huawei",observation_ifindexes={"out":[1]}),
                                   [(ip_network("10.0.0.0/8"),"local")], pi.parse(form,[]))
        self.assertEqual(sql.count("%s"), len(vals))
        self.assertIn("private",vals)
        self.assertIn("public",vals)
        self.assertIn("4",vals)
        with self.assertRaises(ValueError):
            pi.parse(dict(form,src_class="x' OR 1=1"),[])

    def compare(self, query, ch):
        table = " UNION ALL ".join(f"SELECT '{addr}' AS src_ip" for examples in CASES.values() for addr in examples)
        sql = f"SELECT src_ip,{ip.expression('src_ip',ch)},{ip.expression('src_ip',ch,True)} FROM ({table}) addresses"
        rows = list(query(sql))
        self.assertEqual(len(rows),sum(map(len,CASES.values())))
        for addr, kind, family in rows:
            self.assertEqual(kind,ip.classify(addr),addr)
            self.assertEqual(family, "" if kind=="invalid" else "6" if ":" in addr else "4",addr)

    def test_clickhouse(self):
        try:
            import chdb
        except ImportError:
            self.skipTest("chdb opcional")
        self.compare(lambda sql: csv.reader(io.StringIO(str(chdb.query(sql,"CSV")))),True)

    @unittest.skipUnless(os.getenv("ORBYMON_TEST_DB")=="1","MariaDB de teste")
    def test_mariadb(self):
        import pymysql
        with pymysql.connect(unix_socket=os.environ["ORBYMON_TEST_SOCKET"],
                             user=os.getenv("ORBYMON_TEST_SOCKET_USER","root")) as db:
            with db.cursor() as cur:
                def query(sql):
                    cur.execute(sql)
                    return cur.fetchall()
                self.compare(query,False)
