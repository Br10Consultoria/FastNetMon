"""Diagnóstico local, sem executar as consultas de evidências ou imprimir IPs."""
from collections import Counter
from ipaddress import IPv4Address
import sys

def inspect_plans(db, source, reputation):
    cur = db.cursor()
    cur.execute("SET SESSION max_statement_time=3")
    cur.execute("START TRANSACTION READ ONLY")
    cur.execute("SELECT COUNT(*), MAX(last_ok), SUM(status='ok') "
                "FROM orby_reputation_sources WHERE LEFT(source,6)='dnsbl_'")
    print("DNSBL total, último sucesso UTC, estados OK:", *cur.fetchone())
    cur.execute("SELECT entry,scope,LEFT(source,6)='dnsbl_' FROM orby_reputation_listings "
                "WHERE removed_at IS NULL AND scope IN ('dedicated','cgnat_pool') "
                "ORDER BY entry,source LIMIT 501")
    rows = cur.fetchall()
    counts = Counter()
    seen = set()

    class Planner:
        def execute(self, sql, params):
            if not sql.startswith("SELECT "):
                raise ValueError("consulta inesperada")
            flow = " FROM orby_flow_minute " in sql
            if not flow and "FROM orby_attack_events " not in sql:
                raise ValueError("tabela inesperada")
            for mode in (("fluxos", "fluxos_ix") if flow else ("eventos",)):
                query = sql
                if mode == "fluxos_ix":
                    query = sql.replace(" FROM orby_flow_minute ",
                                        " FROM orby_flow_minute FORCE INDEX (ix_flow_local_time) ")
                cur.execute("EXPLAIN " + query, params)
                columns = [c[0].lower() for c in cur.description]
                for row in cur.fetchall():
                    plan = dict(zip(columns, row))
                    counts[mode, plan["type"], plan["key"] or "-"] += 1
                    estimates[mode] = max(estimates[mode], int(plan["rows"] or 0))

        def fetchall(self):
            return []

    estimates = Counter()
    for entry, scope, dns in rows:
        if not dns or entry in seen or len(seen) >= 5:
            continue
        try:
            IPv4Address(entry)
        except ValueError:
            continue
        seen.add(entry)
        reputation.suspects(Planner(), source, entry, reputation.MAIL, scope)
    print("IPs DNSBL avaliados:", len(seen))
    for key, n in sorted(counts.items()):
        print(*key, "planos:", n)
    for mode, n in sorted(estimates.items()):
        print(mode, "máximo estimado de linhas pelo otimizador:", n)
    return 0 if seen else 2


def main():
    sys.path.insert(0, "/opt/orbymon/src")
    from fmn_filters import reputation, mysql_sink, bidir_config
    cfg = bidir_config.read_config("/etc/orbymon/bidir.json")
    db = mysql_sink.connection_from_env(read_timeout=6)
    try:
        return inspect_plans(db, cfg["source"], reputation)
    finally:
        db.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        print("Diagnóstico interrompido:", type(exc).__name__, "código", code)
        sys.exit(1)
