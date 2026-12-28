#!/usr/bin/env bash
# Provisiona o notificador passivo sem ativar timer ou enviar mensagens.
set -Eeuo pipefail
umask 022
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ $EUID -eq 0 && "$BASE" == /opt/orbymon ]] || { echo "Execute como root em /opt/orbymon" >&2; exit 1; }
[[ "${1:-}" == --prepare && $# -eq 1 ]] || { echo "Uso: bash scripts/setup-scan-notify.sh --prepare" >&2; exit 2; }
[[ -s /etc/orbymon/pipeline.env && -x "$BASE/.venv/bin/python" ]]
# Valida a instancia e a conta efetivamente autenticada, nao todos os hosts.
LOCAL_ID=$(mariadb orbymon -NBe "SELECT CONCAT_WS('|',@@hostname,@@port,@@server_id,DATABASE())")
ACCOUNT=$(systemd-run --wait --pipe --collect \
  -p User=orbymon -p Group=orbymon -p WorkingDirectory=/opt/orbymon \
  -p EnvironmentFile=/etc/orbymon/pipeline.env -p Environment=PYTHONPATH=/opt/orbymon/src \
  "$BASE/.venv/bin/python" -c '
import sys
from fmn_filters.mysql_sink import connection_from_env
db = connection_from_env()
try:
    with db.cursor() as cur:
        cur.execute("SELECT CONCAT_WS(CHAR(124),@@hostname,@@port,@@server_id,DATABASE()),CURRENT_USER()")
        instance, account = cur.fetchone()
        if instance != sys.argv[1]:
            raise RuntimeError("Pipeline aponta para outro endpoint MariaDB")
        print(account)
finally:
    db.close()
' "$LOCAL_ID")
DB_USER="${ACCOUNT%@*}"
DB_HOST="${ACCOUNT##*@}"
[[ "$ACCOUNT" == "$DB_USER@$DB_HOST" && "$DB_USER" =~ ^[A-Za-z0-9_]+$ && "$DB_HOST" =~ ^[A-Za-z0-9_.:%-]+$ ]] || {
  echo "Conta do pipeline invalida; nenhuma alteracao" >&2; exit 1; }
for sql in scan_watch.sql udp_watch.sql investigation_cases.sql security_operations.sql; do
  mariadb orbymon < "$BASE/sql/$sql"
done
mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.orby_scan_notify_state TO '$DB_USER'@'$DB_HOST'"
for table in orby_scan_findings orby_udp_findings orby_scan_windows orby_udp_windows; do
  mariadb -e "GRANT SELECT ON orbymon.$table TO '$DB_USER'@'$DB_HOST'"
done
# Nao substituir unidades do administrador, inclusive mascaradas e drop-ins.
CHANGED=0
for unit in orbymon-scan-notify.service orbymon-scan-notify.timer; do
  state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null || true)
  case "$state" in
    not-found)
      target="/etc/systemd/system/$unit"
      if [[ -e "$target" || -L "$target" ]]; then
        echo "Unidade local existente preservada: $unit"
        continue
      fi
      install -m 0644 "$BASE/deploy/systemd/$unit" "$target"
      CHANGED=1 ;;
    loaded|masked) echo "Unidade existente preservada: $unit" ;;
    *) echo "Estado de unidade nao reconhecido: $unit ($state)" >&2; exit 1 ;;
  esac
done
if (( CHANGED )); then
  systemctl daemon-reload
fi
for unit in orbymon-scan-notify.service orbymon-scan-notify.timer; do
  echo "$unit: $(systemctl is-enabled "$unit" 2>/dev/null || true) / $(systemctl is-active "$unit" 2>/dev/null || true)"
done
echo "[OK] Notificador preparado. Nenhum timer ativado, nenhuma mensagem enviada."
