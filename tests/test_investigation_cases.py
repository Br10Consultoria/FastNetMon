import unittest
from fmn_filters import investigation_cases as ic
class Tests(unittest.TestCase):
    def test_key_and_note(self):
        k=ic.key(dict(ip="192.0.2.1",direction="out",kind="horizontal",target="9200"))
        self.assertEqual(k,("192.0.2.1","out","horizontal","9200"))
        self.assertRaises(ValueError,ic.key,dict(ip="192.0.2.1",direction="out",kind="horizontal",target="0"))
        self.assertRaises(ValueError,ic.note,dict(status="confirmed",note=""))
    def test_notes_no_mitigation(self):
        calls=[]
        def q(sql,args,**kw):
            calls.append((sql,args,kw));return [(1,)]
        ic.add_note(q,("192.0.2.1","out","horizontal","9200"),"review","Validar aplicação","admin")
        self.assertEqual(len(calls),2)
        self.assertIn("INSERT INTO orby_investigation_notes",calls[1][0])
        self.assertNotIn("mitigation",calls[1][0])

    def test_udp_notes_are_separate(self):
        calls=[]
        def q(sql,args,**kw):
            calls.append((sql,args,kw));return [(1,)]
        ic.add_note(q,("192.0.2.1","out","horizontal","161"),"review","Validar aplicação","admin","udp")
        self.assertIn("orby_udp_findings",calls[0][0])
        self.assertIn("orby_udp_investigation_notes",calls[1][0])
        self.assertIn("UTC_TIMESTAMP()",calls[1][0])
        self.assertRaises(ValueError,ic.tables,"other")
