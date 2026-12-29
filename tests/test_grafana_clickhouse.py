"""Dashboards no ClickHouse: cada consulta convertida roda no motor real (chdb) com dados de exemplo,
com as macros expandidas como o plugin grafana-clickhouse-datasource faz."""
import calendar
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

from fmn_filters import clickhouse as ch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grafana"))
import clickhouse_sql as cs  # noqa: E402
import build_asn_groups as ag  # noqa: E402
import build_transit_networks as tr  # noqa: E402

try:
    from chdb import session as chs
    HAVE_CHDB = True
except ImportError:
    HAVE_CHDB = False

# Janela fechada dentro da retenção de 30 dias do ClickHouse.
T0 = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=10, minute=0, second=0, microsecond=0, tzinfo=None)
FROM = calendar.timegm(T0.timetuple())
TO = FROM + 3600                                   # 10:00 a 11:00 UTC


def expand(sql):
    sql = re.sub(r"\$__timeFilter\(([\w.]+)\)", r"\1 >= toDateTime(%d) AND \1 <= toDateTime(%d)" % (FROM, TO), sql)
    return sql.replace("$__fromTime", "toDateTime(%d)" % FROM).replace("$__toTime", "toDateTime(%d)" % TO)


def pair(m, src, dst, proto="udp", port=53, inp=10, out=20, direction=0, sc="US", dc="BR", sasn=15169, pk=2048.0):
    return ("huawei", T0 + timedelta(minutes=m), src, dst, proto, port, inp, out, direction,
            src.rsplit(".", 1)[0] + ".0/24" if "." in src else "", dst.rsplit(".", 1)[0] + ".0/24" if "." in dst else "",
            sasn, 262687, "Google LLC" if sasn else "", "BR10", sc, dc, 37.7 if sc else None, -122.4 if sc else None,
            -12.9, -38.5, pk, pk * 700, 1)


class ConvertTests(unittest.TestCase):
    def test_rules(self):
        sql = ("SELECT src_ip AS 'IP', GROUP_CONCAT(DISTINCT NULLIF(src_prefix,'') ORDER BY src_prefix SEPARATOR ', ' "
               "LIMIT 3) AS b, TIMESTAMPDIFF(SECOND,MAX(bucket_utc),UTC_TIMESTAMP()) AS c FROM orby_ip_pairs_minute "
               "WHERE EXISTS (SELECT 1 FROM orby_net_prefixes np WHERE np.kind='protected' AND INET_ATON(src_ip) "
               "BETWEEN np.v_start AND np.v_end) AND $__timeFilter(bucket_utc)")
        out = cs.convert_sql(sql)
        self.assertIn('AS "IP"', out)
        self.assertIn("groupUniqArray(nullIf(src_prefix,''))", out)
        self.assertIn("dateDiff('second',MAX(bucket_utc),now('UTC'))", out)
        self.assertIn("arrayExists(r -> IPv4StringToNumOrDefault(src_ip)", out)
        with self.assertRaises(ValueError):
            cs.convert_sql("SELECT DATE_FORMAT(x) FROM t WHERE INET_ATON(a.b + 1)")

    def test_asn_generated_files_match(self):
        for ch_enabled, folder in ((False, "dashboards"), (True, "dashboards-clickhouse")):
            generated = json.loads((ROOT / "grafana" / folder / "orbyflow-grupos-asn.json").read_text())
            self.assertEqual(ag.build(ch_enabled), generated)
            cfg = {"source": "huawei", "observation_ifindexes": {"in": [10], "out": [20]},
                   "strict_edge_direction": True, "ipv6_protected_cidrs": ["2804:4fa8::/32"]}
            scoped = ag.build(ch_enabled, cfg)
            sql = scoped["panels"][0]["targets"][0]["rawSql"]
            self.assertIn("p.input_if IN (10)", sql)
            self.assertIn("p.output_if IN (20)", sql)
            self.assertIn("p.netflow_direction=0", sql)
            self.assertIn("p.netflow_direction=1", sql)
            self.assertIn("*8/60", sql)
            self.assertNotIn("$__interval_s", sql)
            self.assertIn("CASE WHEN '${lado}'='src' THEN p.dst_ip ELSE p.src_ip END", sql)
            self.assertIn("isIPAddressInRange" if ch_enabled else "INET6_ATON", sql)

    def test_generated_files_match(self):
        for name in cs.DASHBOARDS:
            src = json.loads((ROOT / "grafana" / "dashboards" / (name + ".json")).read_text())
            gen = json.loads((ROOT / "grafana" / "dashboards-clickhouse" / (name + ".json")).read_text())
            self.assertEqual(cs.convert_dashboard(src)[0], gen, "%s desatualizado: rode grafana/clickhouse_sql.py"
                             % name)
            self.assertEqual(src["uid"], gen["uid"])                    # mesmo UID: substitui no Grafana


@unittest.skipUnless(HAVE_CHDB, "chdb nao instalado")
class RunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.s = chs.Session(str(cls.tmp / "db"))
        for sql in ch.schema(30):
            cls.s.query(sql)
        cls.s.query("USE orbyflow")
        rows = []
        for m in range(0, 50, 5):
            rows += [pair(m, "8.8.8.%d" % i, "187.87.201.40") for i in range(1, 6)]
            rows += [pair(m, "45.238.170.70", "1.1.1.1", "tcp", 443, 20, 10, 1, "BR", "AU", 262687)]   # pool na origem
            rows += [pair(m, "203.0.113.9", "45.238.171.80", "tcp", 22, sc="CN", sasn=4134)]           # pool no destino
            rows += [pair(m, "100.64.65.10", "9.9.9.9", "tcp", 23, 30, 10, sc="", dc="CH", sasn=0)]     # privado
            rows += [pair(m, "2001:db8::1", "2804:4fa8::5", "udp", 443, sc="", dc="", sasn=0)]          # IPv6
        cls.s.query("INSERT INTO orby_ip_pairs_minute (%s) FORMAT TabSeparated\n%s"
                    % (",".join(ch.PAIRS_COLUMNS), ch.encode_rows(rows).decode()))
        dims = {"orby_interface_names": [("huawei", 10, "100GE0/1/0"), ("huawei", 20, "Eth-Trunk1")],
                "orby_country_names": [("US", "Estados Unidos"), ("BR", "Brasil"), ("CN", "China")],
                "orby_net_prefixes": [("protected", "187.87.201.0/24", "", 3143092480, 3143092735),
                                      ("protected", "45.238.170.0/23", "", 770615808, 770616319),
                                      ("pool", "45.238.170.64/26", "NAT-POOL-08", 770615872, 770615935),
                                      ("pool", "45.238.171.64/26", "NAT-POOL-09", 770616128, 770616191),
                                      ("private", "100.64.64.0/19", "", 1681932288, 1681940479),
                                      ("group", "203.0.113.0/24", "Cache CDN", 3405803776, 3405804031)],
                "orby_asn_group_members": [(15169, "Google / YouTube"), (4134, "China Telecom")]}
        for t, r in dims.items():
            cls.s.query("INSERT INTO %s (%s) FORMAT TabSeparated\n%s"
                        % (t, ",".join(ch.DIMENSIONS[t][1]), ch.encode_rows(r).decode()))

    @classmethod
    def tearDownClass(cls):
        cls.s.close()
        shutil.rmtree(cls.tmp)

    def test_port_dashboard_traffic_types(self):
        from build_port_investigation import build
        cfg = dict(source="huawei",observation_ifindexes={"in":[10],"out":[10]})
        dash = build(True, cfg, {"protected_cidrs":["45.238.170.0/23"]})
        values = {v["name"]:v["current"]["value"] for v in dash["templating"]["list"]}
        values.update(src_class="public", dst_class="public", dst_family="4")
        for panel in dash["panels"][:6]:
            sql = expand(panel["targets"][0]["rawSql"])
            for choice in ("public", "private"):
                query = sql
                for key, val in dict(values,src_class=choice).items():
                    query = query.replace("$"+"{"+key+":sqlstring}", "'"+val+"'")
                self.assertEqual(bool(str(self.s.query(query))), choice == "public", panel["title"])

    def test_every_converted_query_runs(self):
        empty, total = [], 0
        for name in cs.DASHBOARDS:
            dash = json.loads((ROOT / "grafana" / "dashboards-clickhouse" / (name + ".json")).read_text())
            for p in dash["panels"]:
                for t in p.get("targets", []):
                    if t.get("datasource", {}).get("type") != cs.DS["type"]:
                        continue
                    total += 1
                    sql = expand(t["rawSql"]) + " SETTINGS join_use_nulls=1 FORMAT JSON"
                    try:
                        res = json.loads(str(self.s.query(sql)))
                    except Exception as exc:
                        self.fail("%s / %s: %s\n%s" % (name, p["title"], str(exc)[:400], t["rawSql"][:600]))
                    if not res["data"]:
                        empty.append("%s / %s" % (name, p["title"]))
                    if t["queryType"] == "timeseries":
                        self.assertEqual(res["meta"][0]["name"], "time", p["title"])
        self.assertEqual(total, 50)
        self.assertLessEqual(len(empty), 2, empty)

    def test_asn_groups_dashboard_runs(self):
        dash = json.loads((ROOT / "grafana" / "dashboards-clickhouse" / "orbyflow-grupos-asn.json").read_text())
        out = {}
        for p in dash["panels"]:
            sql = expand(p["targets"][0]["rawSql"].replace("${lado}", "src").replace("$__interval_s", "300"))
            out[p["title"]] = json.loads(str(self.s.query(sql + " SETTINGS join_use_nulls=1 FORMAT JSON")))["data"]
        groups = {r["Grupo"]: r for r in out["Grupos no período"]}
        self.assertIn("Google / YouTube", groups)                  # por ASN
        self.assertIn("Cache CDN", groups)                         # bloco ganha do ASN (203.0.113.9 e AS4134)
        self.assertNotIn("China Telecom", groups)
        self.assertNotIn("Google / YouTube", {r["metric"] for r in out["Banda por grupo"]} - set(groups))
        self.assertTrue(all(r["metric"] != "Outros" for r in out["Banda por grupo"]))
        others = {int(r["ASN"]) for r in out["Maiores ASNs fora dos grupos ('Outros')"]}
        self.assertNotIn(262687, others)                            # o nosso lado nunca e "remoto"
        self.assertNotIn(15169, others)

    def test_asn_scoped_queries_run_with_ipv6_and_strict_edge(self):
        cfg = {"source": "huawei", "observation_ifindexes": {"in": [10], "out": [10]},
               "strict_edge_direction": True, "ipv6_protected_cidrs": ["2804:4fa8::/32"]}
        for side in ("src", "dst"):
            for p in ag.build(True, cfg)["panels"]:
                sql = expand(p["targets"][0]["rawSql"].replace("${lado}", side))
                res = json.loads(str(self.s.query(sql + " SETTINGS join_use_nulls=1 FORMAT JSON")))
                self.assertIn("data", res)

    def test_transit_dashboard_queries(self):
        cfg = {"source": "huawei", "observation_ifindexes": {"in": [10], "out": [10]},
               "transit_customers": [{"name": "Cliente", "asn": 262687,
                                      "cidrs": ["45.238.170.0/23", "2804:4fa8::/32"]}]}
        dash = tr.build(True, cfg, {"protected_cidrs": ["187.87.201.0/24"]})
        for family in ("all", "4", "6"):
            for group in ("all", "0", "1"):
                for p in dash["panels"]:
                    sql = expand(p["targets"][0]["rawSql"].replace("${familia:sqlstring}", "'" + family + "'")
                                 .replace("${rede:sqlstring}", "'" + group + "'")
                                 .replace("now('UTC')", "toDateTime(%d)" % (TO + 3600)))
                    rows = json.loads(str(self.s.query(sql + " FORMAT JSON")))["data"]
                    if group == "0":
                        self.assertTrue(all(r.get("metric", r.get("Rede")) == "Rede própria" for r in rows))
                    if family == "6" and group == "0":
                        self.assertEqual(rows, [])
                    if family == "all" and group == "all" and p["title"] == "Download por rede":
                        self.assertEqual({r["metric"] for r in rows}, {"Rede própria", "Cliente (AS262687)"})
                    if family == "all" and group == "all" and p["title"] == "Upload por rede":
                        self.assertEqual({r["metric"] for r in rows}, {"Cliente (AS262687)"})

    def test_consolidated_asn_queries(self):
        cfg = {"source": "huawei", "observation_ifindexes": {"in": [10], "out": [10]},
               "own_asn_prefixes": [{"asn": 262687, "cidrs": ["187.87.201.0/24"]}],
               "transit_customers": [{"name": "Cliente", "asn": 262687,
                                      "cidrs": ["45.238.170.0/23", "2804:4fa8::/32"]}]}
        profile = {"protected_cidrs": ["187.87.201.0/24"]}
        for family in ("all", "4", "6"):
            for direction in ("Download", "Upload"):
                totals = []
                for by_asn in (False, True):
                    dash = tr.build(True, cfg, profile, by_asn=by_asn)
                    p = next(p for p in dash["panels"] if p["type"] == "table" and p["title"].startswith(direction))
                    sql = expand(p["targets"][0]["rawSql"].replace("${familia:sqlstring}", "'" + family + "'")
                                 .replace("${rede:sqlstring}", "'all'")
                                 .replace("now('UTC')", "toDateTime(%d)" % (TO + 3600)))
                    rows = json.loads(str(self.s.query(sql + " FORMAT JSON")))["data"]
                    totals.append(sum(float(r["Volume"]) for r in rows))
                    if by_asn:
                        self.assertTrue(all(r["Rede"] == "AS262687" for r in rows))
                self.assertEqual(totals[0], totals[1])

    def test_pool_and_interface_names_resolved(self):
        dash = json.loads((ROOT / "grafana" / "dashboards-clickhouse" / "orbyflow-cgnat.json").read_text())
        p = next(p for p in dash["panels"] if "Pool publico na ORIGEM" in p["title"])
        res = json.loads(str(self.s.query(expand(p["targets"][0]["rawSql"]) +
                                          " SETTINGS join_use_nulls=1 FORMAT JSON")))
        row = res["data"][0]
        self.assertEqual(row["Pool"], "NAT-POOL-08")
        self.assertEqual(row["Entrada Huawei"], "Eth-Trunk1")


if __name__ == "__main__":
    unittest.main()
