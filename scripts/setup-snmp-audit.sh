#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$BASE" == /opt/orbymon ]]
id orbymon-admin >/dev/null
[[ -d /etc/orbymon/managed && -d /var/lib/orbymon/admin ]]
command -v snmpbulkwalk >/dev/null || apt-get install -y snmp
install -d -o orbymon-admin -g orbymon-admin -m 0700 /var/lib/orbymon/admin
RULES=/etc/orbymon/managed/firewall-audit.json
if [[ ! -e "$RULES" ]]; then
  printf '[]\n' | install -o orbymon-admin -g orbymon -m 0640 /dev/stdin "$RULES"
fi
install -m 0644 "$BASE/deploy/systemd/orbymon-snmp.service" "$BASE/deploy/systemd/orbymon-snmp.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now orbymon-snmp.timer
if systemctl is-active --quiet orbymon-admin.service; then
  systemctl restart orbymon-admin.service
fi
systemctl is-active orbymon-snmp.timer
