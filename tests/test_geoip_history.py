import unittest
from fmn_filters.geoip_history import enrich_values
class Geo:
    def lookup(self,ip):
        return dict(asn=15169,asn_name="Google LLC",country="US",latitude=37.0,longitude=-97.0)
class HistoryTests(unittest.TestCase):
    def test_only_missing_and_matching_asn(self):
        row=dict(src_ip="8.8.8.8",dst_ip="8.8.4.4",src_asn=15169,dst_asn=13335,
                 src_asn_name="",dst_asn_name="",src_country="",dst_country="BR",
                 src_latitude=None,src_longitude=None,dst_latitude=1,dst_longitude=None)
        changes=enrich_values(row,Geo())
        self.assertEqual(changes,dict(src_asn_name="Google LLC",src_country="US",src_latitude=37.0,src_longitude=-97.0))
