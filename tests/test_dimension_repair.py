import unittest
from fmn_filters import clickhouse as ch

class Cursor:
    def execute(self, sql):
        self.rows = [("BR","Brasil")] if "orby_country_names" in sql else []
    def fetchall(self):
        return self.rows

class FakeClient:
    database="orbyflow"
    def __init__(self):
        self.rows={name:[] for name in ch.DIMENSIONS}
        self.rows["orby_country_names"]=[("BR","Brasil"),("BR","Brasil")]
    def query(self,sql):
        table=sql.split(".")[-1]
        return [dict(zip(ch.DIMENSIONS[table][1],r)) for r in self.rows[table]]
    def execute(self,sql):
        self.rows[sql.split(".")[-1]]=[]
    def insert(self,table,cols,rows):
        name=table.split(".")[-1]
        if name in self.rows:
            self.rows[name].extend(rows)

class RepairTests(unittest.TestCase):
    def test_duplicate_repair_and_idempotence(self):
        c=FakeClient()
        self.assertEqual(ch.sync_dimensions(c,Cursor()),["orby_country_names"])
        self.assertEqual(c.rows["orby_country_names"],[("BR","Brasil")])
        self.assertEqual(ch.sync_dimensions(c,Cursor()),[])
    def test_same_count_wrong_value(self):
        c=FakeClient()
        c.rows["orby_country_names"]=[("BR","Errado")]
        self.assertEqual(ch.sync_dimensions(c,Cursor()),["orby_country_names"])
