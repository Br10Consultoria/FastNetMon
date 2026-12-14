#!/usr/bin/env bash
# Read-only diagnostics. Does not read credential environment files.
set -u
cd /opt/orbymon || exit 1
echo '=== VERSION ==='
git log -1 --oneline
echo '=== SERVICES AND TIMERS ==='
systemctl --failed --no-pager
systemctl list-timers 'orbymon-*' --all --no-pager
echo '=== RECENT FAILURES ==='
for unit in orbymon-flow-rollup-huawei orbymon-ip-huawei orbymon-nat-ingest orbymon-cgnat-outbound orbymon-cgnat-snmp orbymon-health; do
    echo "=== $unit ==="
    systemctl show "$unit.service" -p ActiveState -p SubState -p Result -p ExecMainStatus
    journalctl -u "$unit.service" -p warning -n 10 --no-pager
done
echo '=== STORAGE ==='
df -h / /var/lib/orbymon /var/lib/mysql
echo '=== COLLECTOR FILE AGE ==='
find /var/lib/orbymon/flows/huawei -maxdepth 1 -type f -name 'nfcapd.*' -mmin -5 -printf '%TY-%Tm-%Td %TH:%TM:%TS %s %f\n' | sort | tail -15
