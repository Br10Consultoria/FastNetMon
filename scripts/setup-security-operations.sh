#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$BASE" == /opt/orbymon ]]
mariadb orbymon < "$BASE/sql/investigation_cases.sql"
mariadb orbymon < "$BASE/sql/security_operations.sql"
mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_udp_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]]
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]]
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]]
  mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.orby_scan_notify_state TO '$DB_USER'@'$host'"
  for table in orby_scan_findings orby_udp_findings orby_scan_windows orby_udp_windows; do
    mariadb -e "GRANT SELECT ON orbymon.$table TO '$DB_USER'@'$host'"
  done
done <<< "$HOSTS"
install -m 0644 "$BASE/deploy/systemd/orbymon-scan-notify.service" "$BASE/deploy/systemd/orbymon-scan-notify.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now orbymon-scan-notify.timer
bash "$BASE/scripts/setup-health.sh"
systemctl restart orbymon-admin.service
systemctl is-active orbymon-admin.service orbymon-health.timer orbymon-scan-notify.timer
echo "Avisos de scans opt-in pelo painel Telegram; credenciais preservadas. Nenhuma mitigacao."
