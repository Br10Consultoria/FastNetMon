"""Resultado histórico da Análise Avançada: captura estática e isolamento."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest

from fmn_filters.admin import analysis_views as av
from fmn_filters import flow_query as fq

ROOT = Path(__file__).resolve().parents[1]


def example_result():
    stamp = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    res = fq.Result(
        mode="dstip", order="bytes", expr="proto udp and dst port 443",
        expanded="proto udp and dst port 443",
        start=stamp - timedelta(minutes=10), end=stamp, files=20,
        columns=["IP de destino", "Fluxos", "Pacotes", "Bytes", "pps", "bps"],
        rows=[{"IP de destino":"8.8.8.8","Fluxos":15,"Pacotes":900,
               "Bytes":320000,"pps":15,"bps":900000, "_tags":{"IP de destino":"Google"}}],
        summary={"flows":15,"packets":900,"bytes":320000,"avg_bps":900000,"avg_pps":15},
        series=[
            {"t":stamp-timedelta(minutes=5),"start":stamp-timedelta(minutes=10),
             "end":stamp-timedelta(minutes=5),"bps":700000,"pps":12,"flows":5},
            {"t":stamp,"start":stamp-timedelta(minutes=5),"end":stamp,
             "bps":900000,"pps":15,"flows":10},
        ], notes=["Amostragem NetStream"], elapsed=0.5,
    )
    return res


FORM = {"expr":"proto udp and dst port 443", "mode":"dstip",
        "order":"bytes", "period":"60", "limit":"20","tz":"America/Bahia"}


class SavedResultTests(unittest.TestCase):
    def test_round_trip_preserves_rows_totals_series_and_timestamp(self):
        now = datetime(2026,12,21,18,0,tzinfo=timezone.utc)
        snap = av.snapshot_result(example_result(), FORM, now=now)
        self.assertLess(len(snap.encode("utf-8")),av.SNAPSHOT_LIMIT_BYTES)
        restored, captured = av.restore_snapshot(snap, av.signature(FORM), now=now+timedelta(minutes=2))
        self.assertEqual(captured, now)
        self.assertEqual(restored.rows[0]["IP de destino"],"8.8.8.8")
        self.assertEqual(restored.rows[0]["_tags"]["IP de destino"],"Google")
        self.assertEqual(restored.summary["bytes"],320000)
        self.assertIsInstance(restored.series[0]["t"],datetime)
        self.assertIn("Selecionar esta fatia", fq.svg_series(
            restored.series, links=av.slice_links(restored.series, FORM, "/analise")))

    def test_key_changes_when_query_settings_change(self):
        sig=av.signature(FORM)
        for key,value in (("expr","proto tcp"),("mode","srcip"),
                          ("order","flows"),("period","15"),("tz","UTC"),("limit","50")):
            self.assertNotEqual(sig,av.signature({**FORM,key:value}))
        self.assertEqual(sig,av.signature({**FORM,"csrf":"fake","view_name":"favorite",
                                            "start":"2025-01-01", "end":"2025-01-02"}))
        with self.assertRaisesRegex(ValueError,"não corresponde"):
            av.restore_snapshot(av.snapshot_result(example_result(), FORM),
                                expected_signature=av.signature({**FORM,"mode":"srcip"}))

    def test_expiry_and_future_time(self):
        now=datetime(2026,12,21,18,0,tzinfo=timezone.utc)
        snap=av.snapshot_result(example_result(), FORM, now=now)
        with self.assertRaisesRegex(ValueError,"expirado"):
            av.restore_snapshot(snap, now=now+timedelta(days=16))
        with self.assertRaisesRegex(ValueError,"horário inválido"):
            av.restore_snapshot(snap, now=now-timedelta(hours=1))
        # Janela menor ao reutilizar o último resultado para salvar o favorito.
        with self.assertRaisesRegex(ValueError,"expirado"):
            av.restore_snapshot(snap, now=now+timedelta(minutes=31),
                                max_age=av.RECENT_MAX_AGE)

    def test_rejects_invalid_or_oversized_payload(self):
        with self.assertRaises(ValueError):
            av.restore_snapshot("")
        with self.assertRaises(ValueError):
            av.restore_snapshot("x" * (av.SNAPSHOT_LIMIT_BYTES+1))
        with self.assertRaises(ValueError):
            av.restore_snapshot("{invalid")
        huge=example_result()
        huge.rows=[{"IP de destino":"8.8.8.8","data":"x"*av.SNAPSHOT_LIMIT_BYTES}]
        with self.assertRaisesRegex(ValueError,"grande demais"):
            av.snapshot_result(huge, FORM)

    def test_schema_grants_and_no_nfdump_on_saved_view_get(self):
        sql=(ROOT/"sql/analysis_views.sql").read_text()
        self.assertIn("snapshot_json",sql)
        self.assertIn("orby_analysis_recent",sql)
        for path in ("scripts/setup-admin.sh","scripts/update-fleet-safe.sh"):
            text=(ROOT/path).read_text()
            self.assertIn("orby_analysis_recent",text)
            self.assertIn("analysis_views.sql",text)
        db=(ROOT/"src/fmn_filters/admin/db.py").read_text()
        self.assertIn("WHERE username=%s AND id=%s", db)
        self.assertIn("query_signature=%s", db)
        app=(ROOT/"src/fmn_filters/admin/app.py").read_text()
        self.assertIn('store.analysis_view_snapshot(g.user["username"]',app)
        self.assertIn("store.save_recent_analysis",app)
        self.assertIn("restore_snapshot",app)
        self.assertIn("snapshot_result",app)
        self.assertIn('action in ("", "executar")', app)
        template=(ROOT/"src/fmn_filters/admin/templates/analysis.html").read_text()
        self.assertIn("Resultado histórico salvo em",template)
        self.assertIn("view_id",template)


if __name__=="__main__":
    unittest.main()
