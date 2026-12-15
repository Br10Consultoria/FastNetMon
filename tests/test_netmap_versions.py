import json
import unittest
from datetime import datetime,timezone
from unittest.mock import MagicMock
from fmn_filters.netmap_lookup import import_text,decode_snapshot,lookup,FOREVER
from fmn_filters import netmap_versions as v

START="2026-12-14T00:00:00Z"
EXPORT="""/ip firewall nat
add action=jump chain=srcnat jump-target=cgn src-address=100.80.5.0/24
add action=netmap chain=cgn protocol=tcp src-address=100.80.5.128/25 to-addresses=201.130.30.128/25 to-ports=12112-13119
add action=netmap chain=cgn protocol=udp src-address=100.80.5.128/25 to-addresses=201.130.30.128/25 to-ports=12112-13119
"""
POOLS=["201.130.30.128/25"]

class VersionTests(unittest.TestCase):
    def test_indefinite_import(self):
        obj=import_text(EXPORT,START)
        self.assertIsNone(obj["valid_until"])
        self.assertEqual(v.validate_candidate(obj,POOLS)["rules"],2)
        snapshot=decode_snapshot(obj)
        self.assertEqual(snapshot[1],FOREVER)
        self.assertEqual(lookup(snapshot,"201.130.30.145",12487,"udp","2050-01-01T00:00:00Z")["candidates"],["100.80.5.145"])

    def test_duplicate_and_wrong_pool(self):
        obj=import_text(EXPORT,START)
        with self.assertRaises(ValueError):
            v.validate_candidate(obj,["192.0.2.0/24"])
        obj["rules"].append(obj["rules"][0])
        with self.assertRaises(ValueError):
            v.validate_candidate(obj,POOLS)

    def test_historical_version_boundaries(self):
        obj=import_text(EXPORT,START)
        db=MagicMock()
        cur=db.cursor.return_value.__enter__.return_value
        at=datetime(2026,12,14)
        next_at=datetime(2026,12,16)
        cur.fetchone.side_effect=[(1,at,json.dumps(obj)),(next_at,)]
        managed,snap=v.select_snapshot(db,datetime(2026,12,15))
        self.assertTrue(managed)
        self.assertEqual(snap[1],next_at.replace(tzinfo=timezone.utc))
        self.assertEqual(lookup(snap,"201.130.30.145",12487,"udp","2026-12-16T00:00:00Z")["state"],"outside_validity")

    def test_no_fallback_before_first_version(self):
        db=MagicMock()
        cur=db.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect=[None,(1,datetime(2026,12,14),"operator",2)]
        self.assertEqual(v.select_snapshot(db,datetime(2026,12,13)),(True,None))

    def test_activation_does_not_overwrite_newer_version(self):
        db=MagicMock()
        cur=db.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect=[(1,),(2,datetime(2026,12,14),"operator",2),(1,)]
        with self.assertRaises(ValueError):
            v.activate(db,import_text(EXPORT,START),POOLS,"operator",1)
        db.commit.assert_not_called()

    def test_activation_is_append_only(self):
        db=MagicMock()
        cur=db.cursor.return_value.__enter__.return_value
        at=datetime(2026,12,16,1,2,3,456)
        cur.fetchone.side_effect=[(1,),(2,datetime(2026,12,14),"operator",2),(at,),(1,)]
        cur.lastrowid=3
        self.assertEqual(v.activate(db,import_text(EXPORT,START),POOLS,"operator",2),3)
        insert=[x.args for x in cur.execute.call_args_list if x.args[0].startswith("INSERT")][0]
        self.assertEqual(insert[1][0],at)
        self.assertIsNone(json.loads(insert[1][3])["valid_until"])
        db.commit.assert_called_once()
