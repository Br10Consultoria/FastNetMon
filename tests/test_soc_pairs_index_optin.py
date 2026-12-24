"""Indice SOC: preflight seguro, opcional e sem DDL implicita."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

from fmn_filters import behavior_watch as bw
from fmn_filters import scan_watch as sw
from datetime import datetime, timedelta
from ipaddress import ip_network

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location(
    "orby_soc_pairs_index", ROOT/"scripts"/"soc-pairs-index.py")
INDEX=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INDEX)


class Cursor:
    def __init__(self,indexes=None,engine="InnoDB",
                 server="10.11.14-MariaDB-0ubuntu0.24.04.1"):
        self.indexes=indexes or [("PRIMARY",1,"source",None),
                                 ("PRIMARY",2,"bucket_utc",None)]
        self.engine=engine
        self.server=server
        self.commands=[]
        self.rows=[]
        self.description=[]
        self.process_list=[]

    def execute(self,sql,params=()):
        self.commands.append((sql,params))
        if sql=="SELECT VERSION()":
            self.rows=[(self.server,)]
        elif "FROM information_schema.TABLES" in sql:
            self.rows=[(self.engine, 23911184, 7689*1024*1024,
                        17055*1024*1024)]
        elif "FROM information_schema.STATISTICS" in sql:
            self.rows=list(self.indexes)
        elif sql=="SHOW FULL PROCESSLIST":
            self.description=[("Id",),("Info",)]
            self.rows=list(self.process_list)
        else:
            self.rows=[]

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class Tests(unittest.TestCase):
    def test_sem_alteracoes_durante_preflight(self):
        cur=Cursor()
        status=INDEX.inspect(cur,142*INDEX.GIB)
        self.assertFalse(status["index_present"])
        self.assertTrue(status["space_ok"])
        self.assertGreater(status["required_free_gib"],32)
        self.assertFalse(any(sql.startswith(("ALTER","CREATE","DROP"))
                             for sql,_ in cur.commands))

    def test_online_ddl_requer_reserva_e_nao_muda_global(self):
        cur=Cursor()
        status=INDEX.inspect(cur,142*INDEX.GIB)
        msg=INDEX.apply(cur,status)
        self.assertIn("online",msg)
        alter=[q for q,_ in cur.commands if q.startswith("ALTER TABLE")]
        self.assertEqual(len(alter),1)
        self.assertIn("ADD INDEX ix_pairs_soc_proto_port_time "
                      "(source,netflow_direction,protocol,dst_port,bucket_utc)",
                      alter[0])
        self.assertIn("ALGORITHM=INPLACE, LOCK=NONE",alter[0])
        self.assertIn(("SET SESSION lock_wait_timeout=10",()),cur.commands)
        self.assertNotIn("DROP INDEX",alter[0])
        self.assertFalse(any(q.startswith("SET GLOBAL") for q,_ in cur.commands))

    def test_sem_espaco_nao_executa_alter(self):
        cur=Cursor()
        status=INDEX.inspect(cur,4*INDEX.GIB)
        self.assertFalse(status["space_ok"])
        with self.assertRaisesRegex(RuntimeError,"Espaco insuficiente"):
            INDEX.apply(cur,status)
        self.assertFalse(any(q.startswith("ALTER TABLE") for q,_ in cur.commands))

    def test_existing_matching_index_is_idempotent(self):
        cols=[(INDEX.INDEX,i,col,None)
              for i,col in enumerate(INDEX.COLUMNS,1)]
        cur=Cursor(indexes=cols)
        status=INDEX.inspect(cur,142*INDEX.GIB)
        self.assertTrue(status["index_present"])
        self.assertIn("ja existe",INDEX.apply(cur,status))
        self.assertFalse(any(q.startswith("ALTER TABLE") for q,_ in cur.commands))

    def test_conflicting_index_name_rejected(self):
        cur=Cursor(indexes=[(INDEX.INDEX,1,"src_ip",None)])
        with self.assertRaisesRegex(RuntimeError,"definicao diferente"):
            INDEX.inspect(cur,142*INDEX.GIB)

    def test_equivalent_index_prevents_duplicate(self):
        cur=Cursor(indexes=[("idx_equivalent",i,col,None)
                            for i,col in enumerate(INDEX.COLUMNS,1)])
        with self.assertRaisesRegex(RuntimeError,"equivalente"):
            INDEX.inspect(cur,142*INDEX.GIB)

    def test_ddl_em_andamento_impede_apply(self):
        cur=Cursor()
        status=INDEX.inspect(cur,142*INDEX.GIB)
        cur.process_list=[(111,"ALTER TABLE orbymon.orby_ip_pairs_minute "
                               "ADD INDEX existing (...)")]
        with self.assertRaisesRegex(RuntimeError,"Outra alteracao"):
            INDEX.apply(cur,status)
        self.assertFalse(any(q.startswith("ALTER TABLE") for q,_ in cur.commands))

    def test_rejeita_versao_e_motor_inesperados(self):
        with self.assertRaisesRegex(RuntimeError,"MariaDB"):
            INDEX.inspect(Cursor(server="5.7.41-MySQL"),142*INDEX.GIB)
        with self.assertRaisesRegex(RuntimeError,"InnoDB"):
            INDEX.inspect(Cursor(engine="MyISAM"),142*INDEX.GIB)

    def test_consulta_horaria_usa_mesmos_filtros_do_indice(self):
        cfg={"source":"huawei",
             "observation_ifindexes":{"in":[334,336],"out":[334,336]}}
        nets=[(ip_network("198.51.100.0/24"),"Rede propia")]
        start=datetime(2026,12,24,0)
        for proto in ("tcp","udp"):
            for direction in ("in","out"):
                sql,args=bw.query(cfg,nets,start,start+timedelta(hours=1),
                                  direction,proto,(21,22,9200))
                self.assertIn("source='huawei'",sql)
                self.assertIn("netflow_direction=%s",sql)
                self.assertIn("bucket_utc >= %s",sql)
                self.assertIn("bucket_utc < %s",sql)
                self.assertIn("dst_port IN (%s,%s,%s)",sql)
                self.assertIn("protocol IN ",sql)
                self.assertEqual(sql.count("%s"),len(args))
                self.assertIn("GROUP BY src_ip,dst_ip,dst_port,"
                              "input_if,output_if,",sql)
                self.assertTrue(sql.startswith("SET STATEMENT max_statement_time=25"))
        schema=(ROOT/"sql"/"ip_analytics.sql").read_text(encoding="utf-8")
        self.assertIn("INDEX ix_pairs_soc_proto_port_time("
                      "source,netflow_direction,protocol,dst_port,bucket_utc)",schema)
        updater=(ROOT/"scripts"/"update-fleet-safe.sh").read_text(encoding="utf-8")
        self.assertNotIn("soc-pairs-index.py",updater)


if __name__ == "__main__":
    unittest.main()
