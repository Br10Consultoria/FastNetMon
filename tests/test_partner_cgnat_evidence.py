"""Parceiro CGNAT: evidências públicas de porta (sem atribuição indevida)."""
from datetime import datetime, timedelta
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from fmn_filters import partner_cgnat_evidence as pe

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026,12,21,17,0)


def form(**changes):
    d={"ip":"45.238.171.3","direction":"out","protocol":"tcp",
       "start":"2026-12-21T16:30","end":"2026-12-21T16:45",
       "mode":"ports","public_port":"","remote_ip":"","remote_port":""}
    d.update(changes)
    return d


class PartnerPortEvidenceTests(TestCase):
    def test_scan_link_keeps_exact_window_and_remote_port(self):
        args = pe.evidence_link("45.238.171.3", "tcp", NOW-timedelta(minutes=10), NOW, remote_port=23)
        self.assertEqual(args["report_remote_port"], 23)
        self.assertEqual(args["report_start"], "2026-12-21T16:50")
        self.assertEqual(args["report_end"], "2026-12-21T17:00")
        self.assertEqual(args["report_direction"], "out")

    def test_contact_link_caps_window_and_never_infers_unknown_port(self):
        args = pe.evidence_link("45.238.171.3", "TCP", NOW-timedelta(hours=5), NOW,
                                "8.8.8.8", 0, contact=True)
        self.assertEqual(args["report_start"], "2026-12-21T16:01")
        self.assertEqual(args["report_end"], "2026-12-21T17:01")
        self.assertEqual(args["report_remote_ip"], "8.8.8.8")
        self.assertEqual(args["report_remote_port"], "")
        self.assertEqual(pe.evidence_link("100.64.1.1", "tcp", NOW-timedelta(minutes=10), NOW), {})
        self.assertEqual(pe.evidence_link("45.238.171.3", "icmp", NOW-timedelta(minutes=10), NOW), {})

    def test_outbound_static_port_is_public_source_port(self):
        o=pe.parse(form(),now=NOW)
        self.assertEqual(pe.expression(o),"src ip 45.238.171.3 and proto tcp")
        self.assertEqual(o["ip"],"45.238.171.3")
        x=pe.parse(form(public_port="22345",remote_ip="8.8.8.8",
                        remote_port="443"),now=NOW)
        self.assertEqual(pe.expression(x),
                         "src ip 45.238.171.3 and proto tcp and src port 22345 "
                         "and dst ip 8.8.8.8 and dst port 443")

    def test_inbound_public_destination_port_not_remote_source(self):
        o=pe.parse(form(direction="in",protocol="udp",public_port="44211",
                         remote_port="53"),now=NOW)
        self.assertEqual(pe.expression(o),
                         "dst ip 45.238.171.3 and proto udp and dst port 44211 "
                         "and src port 53")

    def test_rejects_bad_ip_ports_protocol_dates_and_ranges(self):
        cases=[
            {"ip":"45.238.171.3;rm -rf /"},
            {"ip":"100.80.6.9"},
            {"ip":"45.238.171.0/29"},
            {"ip":"::1"},
            {"public_port":"0"},
            {"public_port":"65536"},
            {"public_port":"443 and any"},
            {"protocol":"both"},
            {"protocol":"icmp"},
            {"mode":"all"},
            {"direction":"unknown"},
            {"remote_ip":"45.9.9.1;echo"},
            {"start":"2026-12-21T10:00","end":"2026-12-21T11:05"},
            {"start":"2026-12-21T16:45","end":"2026-12-21T16:30"},
            {"end":"2026-12-22T17:00"},
            {"start":"2026-11-01T10:00","end":"2026-11-01T10:05"},
        ]
        for fields in cases:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                pe.parse(form(**fields),now=NOW)

    def test_nfdump_18_uses_flow_filter_not_filename_time_window(self):
        for mode in ("ports", "flows"):
            with self.subTest(mode=mode):
                opts = pe.parse(form(mode=mode), now=NOW)
                flags, expr = pe.time_filter(opts, (1, 8, 1))
                self.assertEqual(flags, [])
                self.assertEqual(expr, "(src ip 45.238.171.3 and proto tcp) "
                                 "and first seen > 2026-12-21T16:30:00 "
                                 "and last seen < 2026-12-21T16:45:00")
                with patch.object(pe.fq, "select_files", return_value=["nfcapd.202612211645"]), \
                     patch.object(pe.fq, "nfdump_version", return_value=(1, 8, 1)), \
                     patch.object(pe.fq, "record_output", return_value="csv:%ts"), \
                     patch.object(pe.fq, "_run", return_value="No matching flows") as run:
                    pe.report(opts, Path("/tmp/fake-flows"))
                self.assertNotIn("-t", run.call_args.args[0])
                self.assertEqual(run.call_args.args[0][-1], expr)

    def test_ranking_passes_exact_utc_window_and_produces_public_port(self):
        sample="val,fl,pkt,byt,pps,bps\n22345,17,6000,123456789012345678,7,80\n"
        with patch.object(pe.fq,"select_files",return_value=["nfcapd.202612211630","nfcapd.202612211645"]),\
             patch.object(pe.fq,"nfdump_version",return_value=(1,7,11)),\
             patch.object(pe.fq,"_run",return_value=sample) as run:
            result=pe.report(pe.parse(form(),now=NOW),Path("/tmp/fake-flows"))
        args=run.call_args.args[0]
        self.assertIn("-t",args)
        self.assertEqual(args[args.index("-t")+1],
                         "2026/12/21.16:30:00-2026/12/21.16:45:00")
        self.assertEqual(args[-1],"src ip 45.238.171.3 and proto tcp")
        self.assertIn("srcport/bytes",args)
        self.assertIn("-n",args)
        self.assertEqual(result["rows"][0]["Porta pública"],22345)
        self.assertEqual(result["rows"][0]["Bytes estimados"],123456789012345678)
        self.assertEqual(result["rows"][0]["Registros de fluxo"],17)
        self.assertEqual(result["rows"][0]["PPS média"],round(6000/900,2))
        self.assertTrue(result["limited"])

    def test_raw_flows_show_source_port_destination_and_times(self):
        csvdata=("ts,te,td,sa,da,sp,dp,pr,flg,stos,ipkt,ibyt,in,out,sas,das\n"
                "2026-12-21 16:34:12.000,2026-12-21 16:34:17.000,5,"
                "45.238.171.3,8.8.8.8,22345,443,6,SAP,0,1400,800000,16,334,268341,15169\n")
        with patch.object(pe.fq,"select_files",return_value=["nfcapd.202612211645"]),\
             patch.object(pe.fq,"record_output",return_value="csv:%ts"),\
             patch.object(pe.fq,"nfdump_version",return_value=(1,7,11)),\
             patch.object(pe.fq,"_run",return_value=csvdata) as run:
            result=pe.report(pe.parse(form(mode="flows",public_port="22345"),
                                         now=NOW),Path("/tmp/fake-flows"))
        row=result["rows"][0]
        self.assertEqual(row["Porta pública"],22345)
        self.assertEqual(row["IP remoto"],"8.8.8.8")
        self.assertEqual(row["Porta remota"],"443")
        self.assertEqual(row["Início UTC"],"2026-12-21 16:34:12.000")
        self.assertEqual(row["Fim UTC"],"2026-12-21 16:34:17.000")
        self.assertEqual(row["Flags TCP (fluxo)"],"SAP")
        self.assertIn("src port 22345",run.call_args.args[0][-1])

    def test_inbound_raw_flows_use_destination_as_public_port(self):
        csvdata=("ts,te,td,sa,da,sp,dp,pr,flg,stos,ipkt,ibyt,in,out,sas,das\n"
                 "2026-12-21 16:31:00,2026-12-21 16:31:01,1,"
                 "8.8.8.8,45.238.171.3,52321,35000,17,,0,900,100000,16,334,15169,268341\n")
        with patch.object(pe.fq,"select_files",return_value=["nfcapd.202612211645"]),\
             patch.object(pe.fq,"record_output",return_value="csv:%ts"),\
             patch.object(pe.fq,"nfdump_version",return_value=(1,7,11)),\
             patch.object(pe.fq,"_run",return_value=csvdata):
            result=pe.report(pe.parse(form(mode="flows",direction="in",protocol="udp"),
                                         now=NOW),Path("/tmp/fake-flows"))
        self.assertEqual(result["rows"][0]["Porta pública"],35000)
        self.assertEqual(result["rows"][0]["IP remoto"],"8.8.8.8")
        self.assertEqual(result["rows"][0]["Porta remota"],"52321")

    def test_no_files_does_not_invent_private_identity(self):
        with patch.object(pe.fq,"select_files",return_value=[]),\
             patch.object(pe.fq,"_run") as run:
            r=pe.report(pe.parse(form(),now=NOW),Path("/tmp/empty"))
        self.assertEqual(r["rows"],[])
        self.assertIn("parceiro",r["note"])
        self.assertTrue(r["limited"])
        run.assert_not_called()

    def test_csv_safe_and_explicitly_non_attributed(self):
        row={"IP público":"45.238.171.3","Porta pública":22444,
             "IP remoto":"8.8.8.8","Porta remota":443,
             "Protocolo":"TCP","Início UTC":"2026-12-21 16:34:00",
             "Fim UTC":"2026-12-21 16:34:05","Flags TCP (fluxo)":"S",
             "Pacotes estimados":100,"Bytes estimados":20000,
             "Interface entrada":"=1+2","Interface saída":334}
        o={"query":pe.parse(form(mode="flows"),now=NOW),
           "columns":pe.COLUMNS,"rows":[row],
           "note":"Sem IP privado: parceiro identifica."}
        csv_text=pe.export_csv(o)
        self.assertIn("45.238.171.3",csv_text)
        self.assertIn("22444",csv_text)
        self.assertIn("UTC",csv_text)
        self.assertIn("'=1+2",csv_text)
        self.assertNotIn("100.64.",csv_text)

    def test_compact_report_only_four_fields_and_correct_port(self):
        options = pe.parse(form(mode="flows"), now=NOW)
        detailed = {
            "query": options, "files": 1, "expr": pe.expression(options),
            "columns": pe.COLUMNS,
            "rows": [{
                "IP público": options["ip"], "Porta pública": 22345,
                "Início UTC": "2026-12-21 16:31:00.000",
                "Fim UTC": "2026-12-21 16:31:03.000",
                "Pacotes estimados": 500, "Bytes estimados": 125000,
            }],
        }
        simple = pe.compact_report(detailed)
        self.assertEqual(simple["columns"],pe.COMPACT_COLUMNS)
        self.assertEqual(len(simple["rows"][0]),4)
        row=simple["rows"][0]
        self.assertEqual(row["IP público"],"45.238.171.3")
        self.assertEqual(row["Porta pública"],22345)
        self.assertIn("16:31:00",row["Data/hora UTC"])
        self.assertEqual(row["Tráfego"],"0,125 MB / 500 pacotes estimados")
        csv_text=pe.export_compact_csv(simple)
        self.assertTrue(csv_text.startswith("\ufeff"))
        self.assertEqual(len(csv_text.splitlines()),2)
        self.assertEqual(csv_text.splitlines()[-1].count(";"),3)

    def test_traffic_mb_precision_small_and_large_counters(self):
        opts = pe.parse(form(mode="flows"), now=NOW)
        base = {
            "query": opts, "columns": pe.COLUMNS,
            "rows": [
                {"Porta pública": 12345,
                 "Início UTC": "2026-12-21 16:30:00",
                 "Fim UTC": "2026-12-21 16:30:01",
                 "Bytes estimados": 1, "Pacotes estimados": 1},
                {"Porta pública": 23456,
                 "Início UTC": "2026-12-21 16:30:02",
                 "Fim UTC": "2026-12-21 16:30:04",
                 "Bytes estimados": 1234567890123,
                 "Pacotes estimados": 1234567},
                {"Porta pública": 34567,
                 "Início UTC": "2026-12-21 16:30:05",
                 "Fim UTC": "2026-12-21 16:30:08",
                 "Bytes estimados": 0, "Pacotes estimados": 0},
            ],
        }
        rows = pe.compact_report(base)["rows"]
        self.assertEqual(rows[0]["Tráfego"], "0,000001 MB / 1 pacote estimado")
        self.assertEqual(rows[1]["Tráfego"], "1.234.567,890 MB / 1.234.567 pacotes estimados")
        self.assertEqual(rows[2]["Tráfego"], "0,000 MB / 0 pacotes estimados")
        self.assertEqual(len(rows[1]), 4)
        self.assertIn("MB", pe.export_compact_csv(pe.compact_report(base)))

    def test_no_separate_route_or_duplicate_navigation(self):
        app=(ROOT/"src/fmn_filters/admin/app.py").read_text()
        nav=(ROOT/"src/fmn_filters/admin/templates/base.html").read_text()
        template=(ROOT/"src/fmn_filters/admin/templates/analysis.html").read_text()
        self.assertNotIn('"/parceiro-cgnat-portas"',app)
        self.assertNotIn("partner_cgnat_page",app)
        self.assertNotIn("partner_cgnat_page",nav)
        self.assertIn('report_action in ("public_report", "public_report_csv", "public_report_detail_csv")',app)
        self.assertIn('value="public_report_detail_csv"',template)
        self.assertIn("if not g.nat_access:",app)
        self.assertIn("report_result=report_result",app)
        self.assertIn('name="report_ip"',template)
        self.assertIn("IP público e portas",template)
        self.assertNotIn("partner_cgnat_evidence.html",app)
        self.assertFalse((ROOT/"src/fmn_filters/admin/templates/partner_cgnat_evidence.html").exists())
