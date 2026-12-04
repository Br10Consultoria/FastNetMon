#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$BASE" == /opt/orbymon ]]
mariadb orbymon < "$BASE/sql/behavior_watch.sql"
mariadb orbymon < "$BASE/sql/behavior_history.sql"
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]]
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]]
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]]
  for table in orby_behavior_snapshots orby_behavior_chunks orby_behavior_long_windows orby_behavior_long_findings; do
    mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.$table TO '$DB_USER'@'$host'"
  done
done <<< "$HOSTS"
for table in orby_behavior_long_windows orby_behavior_long_findings; do
  mariadb -e "GRANT SELECT ON orbymon.$table TO 'orbymon_admin'@'127.0.0.1'"
done
install -m 0644 "$BASE/deploy/systemd/orbymon-behavior-long.service" "$BASE/deploy/systemd/orbymon-behavior-long.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl restart orbymon-admin.service
echo "Agregados instalados. Execute a hora atual e valide correlacao antes de habilitar o novo timer."
