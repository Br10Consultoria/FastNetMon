#!/usr/bin/env bash
# Repara apenas tabelas pequenas derivadas do MariaDB. Não toca nos fluxos.
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" - <<'PY'
import os
from pathlib import Path
from fmn_filters.admin.config_store import read_env
from fmn_filters.mysql_sink import connection_from_env
from fmn_filters.clickhouse import Client, DIMENSIONS, locked_sync_dimensions
os.environ.update(read_env(Path("/etc/orbymon/pipeline.env")))
client=Client.from_env(read_env(Path("/etc/orbymon/clickhouse.env")))
if client is None:
    raise SystemExit("ClickHouse nao configurado")
db=connection_from_env()
try:
    print("Dimensoes atualizadas:",locked_sync_dimensions(client,db,log=print,wait=30))
    with db.cursor() as cur:
        for name,(sql,cols,_,_) in DIMENSIONS.items():
            cur.execute(sql)
            expected=sorted(tuple("" if v is None else v for v in r) for r in cur.fetchall())
            actual=sorted(tuple("" if r[c] is None else r[c] for c in cols) for r in client.query("SELECT "+",".join(cols)+" FROM "+client.database+"."+name))
            print(name,"MariaDB:",len(expected),"ClickHouse:",len(actual),"OK" if actual==expected else "DIVERGENCIA")
            if actual!=expected:
                raise SystemExit("Dimensao divergente: "+name)
finally:
    db.close()
PY
