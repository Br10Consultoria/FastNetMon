#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$BASE" == /opt/orbymon ]]
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]]
mariadb orbymon < "$BASE/sql/behavior_watch.sql"
mariadb orbymon < "$BASE/sql/behavior_history.sql"
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]]
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]]
  for table in orby_behavior_windows orby_behavior_findings orby_behavior_snapshots orby_behavior_chunks orby_behavior_long_windows orby_behavior_long_findings; do
    mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.$table TO '$DB_USER'@'$host'"
  done
done <<< "$HOSTS"
RULES=/etc/orbymon/managed/udp-policy.json
if [[ ! -e "$RULES" ]]; then
  PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" -c 'import json; from fmn_filters.udp_policy import DEFAULT; print(json.dumps(DEFAULT))' | install -o orbymon-admin -g orbymon -m 0640 /dev/stdin "$RULES"
fi
install -m 0644 "$BASE/deploy/systemd/orbymon-behavior-watch.service" "$BASE/deploy/systemd/orbymon-behavior-watch.timer" /etc/systemd/system/
for table in orby_behavior_windows orby_behavior_findings orby_behavior_long_windows orby_behavior_long_findings; do
    mariadb -e "GRANT SELECT ON orbymon.$table TO 'orbymon_admin'@'127.0.0.1'"
done
systemctl daemon-reload
systemctl restart orbymon-admin.service
# Run one hour on demand before enabling periodic work.
echo "Instalado. Valide --dry-run e depois systemctl start orbymon-behavior-watch.service."
