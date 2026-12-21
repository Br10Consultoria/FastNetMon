"""Etapa RR Flow: filtros guiados, rankings, MaxMind, visualizações e fatias."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest
from unittest.mock import MagicMock

from fmn_filters.analysis_catalog import service_clause, SERVICES
from fmn_filters.filter_builder import compose
from fmn_filters.admin.analysis_views import validate_view, view_to_form, slice_links
from fmn_filters import flow_query as fq

ROOT = Path(__file__).resolve().parents[1]


class RRFlowStageTests(unittest.TestCase):
    def test_service_port_protocol_catalog(self):
        self.assertIn("proto udp and dst port 443", service_clause("quic"))
        self.assertIn("proto tcp and dst port in [25 465 587]", service_clause("mail"))
        self.assertIn("src port 53", service_clause("dns", "src"))
        for key in SERVICES:
            self.assertLess(len(service_clause(key)), 500)
        for side in (";", "src;rm", "bad"):
            with self.assertRaises(ValueError):
                service_clause("ssh", side)
        with self.assertRaises(ValueError):
            service_clause("not_there")

    def test_group_asn_cidr_country_and_services(self):
        groups = [{"id":11,"name":"CDN teste","members":"AS15169 32934 8.8.8.0/24"}]
        form = {
            "ui_asn_group":"11", "ui_group_side":"dst",
            "ui_country":"BR", "ui_country_side":"src",
            "ui_service":"quic", "ui_service_side":"dst",
        }
        expr = compose(form, groups=groups)
        for x in ("dst as in [15169 32934]", "dst net 8.8.8.0/24",
                  'src geo "BR"', "proto udp and dst port 443"):
            self.assertIn(x, expr)
        self.assertNotIn(";",expr)
        with self.assertRaises(ValueError):
            compose({"ui_asn_group":"99"},groups=groups)
        with self.assertRaises(ValueError):
            compose({"ui_country":"BR;any"})
        with self.assertRaises(ValueError):
            compose({"ui_country":"INTERNAL"})
        self.assertIn('dst geo "IN"',compose({"ui_country":"IN"}))

    def test_country_maxmind_rank_is_partial(self):
        res = fq.Result("dstip","bytes","any","any",
                        datetime(2026,12,20),datetime(2026,12,20,1),1)
        res.rows = [
            {"IP de destino":"8.8.8.8","Fluxos":2,"Pacotes":20,"Bytes":200,
             "pps":2,"bps":20},
            {"IP de destino":"1.1.1.1","Fluxos":1,"Pacotes":10,"Bytes":100,
             "pps":1,"bps":10},
        ]
        res.summary = {"bytes":9000}
        city = MagicMock()
        city.city_reader = object()
        city.lookup.side_effect=lambda ip: {"country":"US" if ip=="8.8.8.8" else "AU"}
        fq.rank_countries_maxmind(res,city,"dstgeo",20,"bytes")
        self.assertEqual(res.mode,"dstgeo")
        self.assertEqual(res.rows[0]["País de destino (MaxMind)"],"US")
        self.assertEqual(res.rows[0]["Bytes"],200)
        self.assertEqual(res.summary["bytes"],9000)
        self.assertTrue(any("PARCIAL" in n for n in res.notes))
        with self.assertRaises(fq.QueryError):
            fq.rank_countries_maxmind(res,None,"srcgeo",20,"bytes")

    def test_view_validation_and_isolation(self):
        f={"view_name":"Ranking SSH", "expr":"@src_rede and dst port 22",
           "mode":"dstip", "order":"bytes","limit":"100",
           "period":"60","tz":"America/Bahia"}
        item=validate_view(f,("UTC","America/Bahia"))
        self.assertEqual(item[:3],("Ranking SSH","@src_rede and dst port 22","dstip"))
        self.assertEqual(item[6],"America/Bahia")
        self.assertEqual((item[7],item[8]),(None,None))
        with self.assertRaises(ValueError):
            validate_view({**f,"mode":"flows","period":"1440"},("UTC","America/Bahia"))
        with self.assertRaises(ValueError):
            validate_view({**f,"view_name":"x"},("UTC","America/Bahia"))
        with self.assertRaises(ValueError):
            validate_view({**f,"limit":"501"},("UTC","America/Bahia"))

    def test_custom_view_timezone_preserved(self):
        v={"expr":"any","mode":"srcip","sort_by":"bytes",
           "row_limit":50,"period":"custom","tz":"America/Bahia",
           "start_utc":datetime(2026,12,20,19,0),
           "end_utc":datetime(2026,12,20,20,0)}
        restored=view_to_form(v)
        self.assertEqual(restored["tz"],"America/Bahia")
        self.assertEqual(restored["start"],"2026-12-20 16:00:00")
        self.assertEqual(restored["end"],"2026-12-20 17:00:00")
        with self.assertRaises(ValueError):
            view_to_form(None)

    def test_graph_time_slice_link_does_not_run(self):
        first=datetime(2026,12,20,19,0)
        series=[{"t":first+timedelta(minutes=x), "start":first+timedelta(minutes=x-1),
                 "end":first+timedelta(minutes=x),"bps":500+x}
                 for x in (1,2,3)]
        form={"expr":"dst port 443 and proto udp",
              "mode":"srcip","order":"flows","limit":"20"}
        urls=slice_links(series,form,"/analise")
        self.assertEqual(len(urls),3)
        self.assertIn("period=custom",urls[0])
        self.assertIn("dst+port+443",urls[0])
        self.assertIn("%3A", urls[0])  # time UTC, percent-encoded
        self.assertNotIn("run=1",urls[0])
        svg=fq.svg_series(series,links=urls)
        self.assertEqual(svg.count('<a href='),3)
        self.assertIn("dst+port+443",svg)
        self.assertIn("%3A", svg)  # URLs não são interpoladas por format-string
        self.assertNotIn("<script",svg)
        self.assertIn("&amp;",svg)
        self.assertTrue(svg.endswith("</svg>"))
        self.assertIn('pico ', svg)
        with self.assertRaises(ValueError):
            slice_links(series,form,"https://evil.example/?next=/analise")

    def test_quick_analysis_does_not_call_advanced_view_helpers(self):
        # Impede regressão: quick_analysis_page não importa 'av' e usa uma
        # estrutura de formulário distinta da Análise Avançada.
        src = (ROOT/"src/fmn_filters/admin/app.py").read_text()
        quick = src.split('def quick_analysis_page():',1)[1].split('def analysis():',1)[0]
        advanced = src.split('def analysis():',1)[1].split('def alarms():',1)[0]
        self.assertIn('chart = fq.svg_series(result.series)', quick)
        self.assertNotIn('av.slice_links', quick)
        self.assertIn('from . import analysis_views as av', advanced)
        self.assertIn('chart = fq.svg_series(result.series, links=av.slice_links(', advanced)
        self.assertIn('url_for("analysis")', advanced)

    def test_ranking_modes_and_deploy(self):
        for mode in ("srcgeo","dstgeo","srcnet24","dstnet24","tcpflags"):
            self.assertIn(mode,fq.MODES)
        upd=(ROOT/"scripts/update-fleet-safe.sh").read_text()
        setup=(ROOT/"scripts/setup-admin.sh").read_text()
        self.assertIn("analysis_views.sql",upd)
        self.assertIn("orby_analysis_views",upd)
        self.assertIn("analysis_views.sql",setup)
        self.assertIn("orby_analysis_views",setup)
        self.assertIn("umask 022\ngit merge --ff-only",upd)
        code=(ROOT/"src/fmn_filters/admin/app.py").read_text()
        html=(ROOT/"src/fmn_filters/admin/templates/analysis.html").read_text()
        for key in ("salvar_visao","excluir_visao","rank_countries_maxmind",
                    "slice_links", "compose(f, form[\"expr\"], asn_options)"):
            self.assertIn(key,code)
        self.assertIn("Minhas visualizações",html)
        self.assertIn("Filtros orientados por grupos",html)


if __name__=="__main__":
    unittest.main()
