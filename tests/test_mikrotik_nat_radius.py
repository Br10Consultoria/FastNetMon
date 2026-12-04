import unittest
from datetime import datetime,timezone,timedelta
from unittest.mock import MagicMock,patch
from fmn_filters.customers import Radius,RadiusError
from fmn_filters.admin.nat_view import radius_candidates
class Tests(unittest.TestCase):
    def test_exact_boundaries_no_minute_cache(self):
        r=Radius({"RADIUS_MODE":"radacct_mysql","RADIUS_DB_HOST":"localhost","RADIUS_DB_NAME":"radius","RADIUS_DB_USER":"reader","RADIUS_TZ":"UTC"})
        at=datetime(2026,12,4,17,0,12)
        row=dict(login="old",inicio=at-timedelta(hours=1),fim=at)
        new=dict(login="new",inicio=at,fim=None)
        with patch.object(r,"_from_db",return_value=[row,new]) as fn:
            self.assertEqual(r.sessions_exact("100.80.5.9",at)["rows"],[new])
            r.sessions_exact("100.80.5.9",at+timedelta(seconds=1))
            self.assertEqual(fn.call_count,2)
    def test_ambiguous_nat_never_queries_radius(self):
        f=dict(mode="public",start="2026-12-04T17:00:00+00:00")
        with patch("fmn_filters.admin.nat_view.Radius") as factory:
            r=radius_candidates(dict(limited=True,private_ips_in_returned_sample=["100.80.5.9"]),f,{})
            self.assertEqual(r["state"],"ambiguous")
            factory.assert_not_called()
    def test_candidate_and_source_cap(self):
        f=dict(mode="public",start="2026-12-04T17:00:00+00:00")
        result=dict(limited=False,private_ips_in_returned_sample=["100.80.5.9"],rows=[dict(exporter="172.29.29.2",export_sysid=1)])
        with patch("fmn_filters.admin.nat_view.Radius") as factory:
            radius=factory.return_value
            radius.enabled=True
            radius.sessions_exact.return_value=dict(rows=[dict(login="a",inicio=datetime(2026,12,4,16),fim=None)],source_limit_reached=False)
            self.assertEqual(radius_candidates(result,f,{})["state"],"candidate")
            radius.sessions_exact.return_value["source_limit_reached"]=True
            self.assertEqual(radius_candidates(result,f,{})["state"],"ambiguous")
            radius.close.assert_called()
    def test_open_stop_validation(self):
        self.assertTrue(Radius._open_stop(None))
        self.assertTrue(Radius._open_stop("0000-00-00 00:00:00"))
        self.assertFalse(Radius._open_stop("invalid"))
