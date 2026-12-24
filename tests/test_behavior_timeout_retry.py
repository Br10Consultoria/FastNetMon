"""Regressao MariaDB 1969: mesma amostra nas seis fatias e nenhuma escrita parcial."""
import unittest
from datetime import datetime,timedelta
from ipaddress import ip_network
from unittest import mock

from fmn_filters import behavior_watch as bw


START=datetime(2026,12,23,19)
END=START+timedelta(hours=1)
NETS=[(ip_network("198.51.100.0/24"),"Rede propria")]
CFG={"source":"huawei",
     "observation_ifindexes":{"in":[175],"out":[175]}}
PORTS=(21,22,9200)


class Timeout(Exception):
    pass


class QueryCursor:
    def __init__(self, full_timeout=False, shard_timeout_at=None, other_error=None):
        self.calls=[]
        self.full_timeout=full_timeout
        self.shard_timeout_at=shard_timeout_at
        self.other_error=other_error
        self.last=[]
        self.rows=[]
        for chunk in range(6):
            at=START+timedelta(minutes=10*chunk)
            for j in range(2):
                # A mesma fatia de 10min nao aparece em duas subconsultas.
                self.rows.append((
                    "192.0.2.%d"%(chunk*2+j+1),
                    "198.51.100.%d"%(chunk*2+j+1),
                    9200,175,175,1,at,at,
                    int((at-datetime(1970,1,1)).total_seconds()//600),
                ))

    def execute(self, sql, params=()):
        self.calls.append((sql,params))
        if not sql.startswith("SET STATEMENT") or "orby_ip_pairs_minute" not in sql:
            return 0
        self.assert_bindings(sql,params)
        begin,end=params[:2]
        if end-begin==timedelta(hours=1):
            if self.other_error is not None:
                raise self.other_error
            if self.full_timeout:
                raise Timeout(1969, "Query execution was interrupted")
        if begin==self.shard_timeout_at:
            raise Timeout(1969,"Query execution was interrupted")
        self.last=[r for r in self.rows if begin<=r[6]<end]
        return len(self.last)

    def fetchall(self):
        return list(self.last)

    @staticmethod
    def assert_bindings(sql,params):
        if sql.count("%s")!=len(params):
            raise AssertionError("Parametro SQL nao vinculado")


class TestHourlyTimeoutRetry(unittest.TestCase):
    def test_recuperacao_6x10min_equivale_ao_grupo_horario(self):
        normal=QueryCursor()
        timeout=QueryCursor(full_timeout=True)
        expected=bw.read_rows(normal,CFG,NETS,START,END,"in","tcp",PORTS)
        recovered=bw.read_rows(timeout,CFG,NETS,START,END,"in","tcp",PORTS)
        self.assertEqual(recovered,expected)
        self.assertEqual(len(recovered),12)
        self.assertEqual(len(timeout.calls),7)
        self.assertEqual([q[1][0] for q in timeout.calls[1:]],
                         [START+timedelta(minutes=10*i) for i in range(6)])
        self.assertTrue(all(q[1][1]-q[1][0]==timedelta(minutes=10)
                            for q in timeout.calls[1:]))
        self.assertEqual(
            bw.analyze([
                {"src_ip":r[0],"dst_ip":r[1],"dst_port":r[2],
                 "input_if":r[3],"output_if":r[4],"records":r[5],
                 "first":r[6],"last":r[7],"slice":r[8],
                 "network":"Rede propria"} for r in recovered],"tcp","in"),
            bw.analyze([
                {"src_ip":r[0],"dst_ip":r[1],"dst_port":r[2],
                 "input_if":r[3],"output_if":r[4],"records":r[5],
                 "first":r[6],"last":r[7],"slice":r[8],
                 "network":"Rede propria"} for r in expected],"tcp","in"))

    def test_somente_erro_1969_aciona_resgate(self):
        cur=QueryCursor(other_error=Timeout(1142,"UPDATE denied"))
        with self.assertRaises(Timeout) as cm:
            bw.read_rows(cur,CFG,NETS,START,END,"in","tcp",PORTS)
        self.assertEqual(cm.exception.args[0],1142)
        self.assertEqual(len(cur.calls),1)

    def test_falha_de_fatia_nao_gera_grupo_parcial(self):
        cur=QueryCursor(full_timeout=True,
                        shard_timeout_at=START+timedelta(minutes=20))
        with self.assertRaises(Timeout):
            bw.read_rows(cur,CFG,NETS,START,END,"in","tcp",PORTS)
        self.assertEqual(len(cur.calls),4)

    def test_limite_de_pares_cumulativo_entre_fatias(self):
        cur=QueryCursor(full_timeout=True)
        with mock.patch.object(bw,"MAX_ROWS",3):
            with self.assertRaisesRegex(RuntimeError,"Limite total"):
                bw.read_rows(cur,CFG,NETS,START,END,"in","tcp",PORTS)
        self.assertEqual(len(cur.calls),3)

    def test_resgate_so_para_hora_alinhada(self):
        cur=QueryCursor(full_timeout=True)
        with self.assertRaises(Timeout):
            bw.read_rows(cur,CFG,NETS,START+timedelta(minutes=5),
                         END+timedelta(minutes=5),"in","tcp",PORTS)
        self.assertEqual(len(cur.calls),1)

    def test_preservar_atomicidade_da_execucao_quando_fatia_falha(self):
        # Mesma conexao e transacao do watcher original. Nenhum INSERT/DELETE
        # pode acontecer antes de as quatro faces completarem a leitura.
        cursor=QueryCursor(full_timeout=True,
                           shard_timeout_at=START+timedelta(minutes=20))
        class Context:
            def __enter__(self):
                return cursor
            def __exit__(self,*args):
                return False
        db=mock.MagicMock()
        db.cursor.return_value=Context()
        with mock.patch.object(bw.sw,"networks",return_value=NETS):
            with self.assertRaises(Timeout):
                bw.run(
                    db,CFG,{},end=END,
                    tcp_policy={"extra_ports":[],"horizontal_min":5},
                    udp_policy={"ports":(161,),"horizontal_min":12})
        db.rollback.assert_called_once()
        db.commit.assert_not_called()
        self.assertFalse(any(sql.lstrip().upper().startswith(
            ("INSERT","DELETE","UPDATE")) for sql,_ in cursor.calls))

    def test_resgate_tem_orcamento_global_limite(self):
        cur=QueryCursor(full_timeout=True)
        with mock.patch.object(bw.time,"monotonic",side_effect=[0.0,81.0]):
            with self.assertRaisesRegex(RuntimeError,"tempo da recuperação"):
                bw.read_rows(cur,CFG,NETS,START,END,"in","tcp",PORTS)
        self.assertEqual(len(cur.calls),1)


if __name__=="__main__":
    unittest.main()
