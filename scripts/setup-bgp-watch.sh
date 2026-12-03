#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$BASE" == /opt/orbymon ]]
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]]
mariadb orbymon < "$BASE/sql/bgp_watch.sql"
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]]
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]]
  for table in orby_bgp_watch orby_bgp_watch_checks; do
    mariadb -e "GRANT SELECT, INSERT, UPDATE, DELETE ON orbymon.$table TO '$DB_USER'@'$host'"
  done
done <<< "$HOSTS"
install -m 0644 "$BASE/deploy/systemd/orbymon-bgp-watch.service" "$BASE/deploy/systemd/orbymon-bgp-watch.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl start orbymon-bgp-watch.service
systemctl enable --now orbymon-bgp-watch.timer
systemctl is-active orbymon-bgp-watch.timer
