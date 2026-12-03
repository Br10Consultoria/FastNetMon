#!/usr/bin/env bash
# Instala somente observacao de varreduras. Nenhuma alteracao em roteador ou mitigacao.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute com sudo" >&2; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ -x "$BASE/.venv/bin/python" && -s /etc/orbymon/pipeline.env && -s /etc/orbymon/bidir.json ]]
[[ "$BASE" == /opt/orbymon ]] || { echo "Instale a partir de /opt/orbymon" >&2; exit 1; }
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]] || { echo "DB user invalido" >&2; exit 1; }
mariadb orbymon < "$BASE/sql/udp_watch.sql"
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]] || { echo "Usuario do pipeline inexistente" >&2; exit 1; }
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]] || { echo "Host DB invalido" >&2; exit 1; }
  for table in orby_udp_windows orby_udp_findings; do
    mariadb -e "GRANT SELECT, INSERT, UPDATE, DELETE ON orbymon.$table TO '$DB_USER'@'$host'"
  done
done <<< "$HOSTS"
install -m 0644 "$BASE/deploy/systemd/orbymon-udp-watch.service" "$BASE/deploy/systemd/orbymon-udp-watch.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl start orbymon-udp-watch.service
systemctl enable --now orbymon-udp-watch.timer
systemctl is-active orbymon-udp-watch.timer
if systemctl is-active --quiet orbymon-admin.service; then
  systemctl restart orbymon-admin.service
fi
journalctl -u orbymon-udp-watch.service -n 10 --no-pager
