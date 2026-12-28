#!/usr/bin/env bash
# Migra somente o schema de integridade; nao ativa coleta, nao muda TTL,
# nao reinicia MariaDB/ClickHouse e nao apaga historico.
set -Eeuo pipefail
BASE=$(cd "$(dirname "$0")/.." && pwd)
[[ $EUID == 0 ]] || { echo "Execute como root" >&2; exit 1; }
[[ -s /etc/orbymon/pipeline.env && -x "$BASE/.venv/bin/python" ]] || {
  echo "Pipeline ou venv ausente" >&2; exit 1; }
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]] || { echo "Usuario do pipeline invalido" >&2; exit 1; }
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]] || { echo "Usuario do pipeline ausente" >&2; exit 1; }
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]] || { echo "Host MariaDB invalido" >&2; exit 1; }
done <<< "$HOSTS"

# Evitar migrar o socket local quando a aplicacao aponta para outra instancia.
LOCAL_ID=$(mariadb orbymon -NBe "SELECT CONCAT_WS('|',@@hostname,@@port,@@server_id,DATABASE())")
systemd-run --wait --pipe --collect \
  -p User=orbymon -p Group=orbymon \
  -p "WorkingDirectory=$BASE" -p EnvironmentFile=/etc/orbymon/pipeline.env \
  -p "Environment=PYTHONPATH=$BASE/src" \
  "$BASE/.venv/bin/python" -c '
import sys
from fmn_filters.mysql_sink import connection_from_env
db = connection_from_env()
try:
    with db.cursor() as cur:
        cur.execute("SELECT CONCAT_WS(\x27|\x27,@@hostname,@@port,@@server_id,DATABASE())")
        if cur.fetchone()[0] != sys.argv[1]:
            raise RuntimeError("Pipeline aponta para outro endpoint MariaDB")
finally:
    db.close()
' "$LOCAL_ID"

for kind in f2 f4; do
  mariadb orbymon < "$BASE/sql/${kind}_outbox.sql"
  while IFS= read -r host; do
    mariadb -e "GRANT SELECT,INSERT,UPDATE ON orbymon.orby_${kind}_outbox TO '$DB_USER'@'$host'"
  done <<< "$HOSTS"
done

if [[ -s /etc/orbymon/clickhouse-admin.env ]]; then
  systemd-run --wait --pipe --collect \
    -p "WorkingDirectory=$BASE" \
    -p EnvironmentFile=/etc/orbymon/clickhouse-admin.env \
    -p "Environment=PYTHONPATH=$BASE/src" \
    "$BASE/.venv/bin/python" -m fmn_filters.clickhouse --integrity-schema
elif [[ -s /etc/orbymon/clickhouse.env ]]; then
  echo "ClickHouse configurado sem credencial administrativa: revisar antes de ativar outbox." >&2
  exit 1
else
  echo "ClickHouse nao configurado: apenas schema MariaDB."
fi
echo "Schema de integridade preparado; nenhuma ativacao automatica."
