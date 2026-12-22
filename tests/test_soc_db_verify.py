"""Regressao: o schema SOC deve existir na MESMA conexao do pipeline."""
import unittest
from unittest import mock
from fmn_filters.soc_db_verify import verify, main, REQUIRED


class Cursor:
    def __init__(self, present=REQUIRED, db="orbymon", host="db-live", port=3306,
                 user="orbymon@%"):
        self.present = present
        self.result = (db, host, port, user)
        self.calls = []

    def execute(self, sql, args=()):
        self.calls.append((sql, args))

    def fetchone(self):
        return self.result

    def fetchall(self):
        return [(x,) for x in self.present]


class DB:
    def __init__(self, cur):
        self.cur = cur
        self.closed = False

    def cursor(self):
        class Context:
            def __enter__(self_):
                return self.cur

            def __exit__(self_, *args):
                pass
        return Context()

    def close(self):
        self.closed = True


class VerifyTests(unittest.TestCase):
    def test_maria_runtime_completo(self):
        cur = Cursor()
        value = verify(cur)
        self.assertEqual(value["database"], "orbymon")
        self.assertEqual(value["missing"], ())
        self.assertEqual(cur.calls[1][1], ("orbymon",) + REQUIRED)
        self.assertEqual(len(cur.calls), 2)
        self.assertTrue(all("SELECT" in x[0] for x in cur.calls))

    def test_maria_runtime_diferente_tem_tabelas_ausentes(self):
        cur = Cursor(present=())
        value = verify(cur)
        self.assertEqual(value["missing"], REQUIRED)

    def test_tabela_ausente_retorna_erro_sem_escrever_ou_expor_senha(self):
        cur = Cursor(present=REQUIRED[1:])
        db = DB(cur)
        with mock.patch("fmn_filters.mysql_sink.connection_from_env", return_value=db), \
             mock.patch("sys.stdout") as stdout:
            with self.assertRaises(SystemExit) as err:
                main()
        self.assertEqual(err.exception.code, 2)
        self.assertTrue(db.closed)
        output = " ".join(str(call) for call in stdout.write.call_args_list)
        self.assertNotIn("PASSWORD", output)
        self.assertFalse(any(
            any(keyword in sql.upper() for keyword in ("CREATE ", "INSERT ", "UPDATE ", "DELETE "))
            for sql, _ in cur.calls
        ))

    def test_schema_completo_main_nao_escreve(self):
        db = DB(Cursor())
        with mock.patch("fmn_filters.mysql_sink.connection_from_env", return_value=db):
            main()
        self.assertTrue(db.closed)

    def test_sem_database_falha(self):
        with self.assertRaisesRegex(RuntimeError, "sem banco"):
            verify(Cursor(db=None))


if __name__ == "__main__":
    unittest.main()
