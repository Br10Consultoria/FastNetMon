#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$BASE" == /opt/orbymon ]]
mariadb orbymon < "$BASE/sql/scan_watch.sql"
mariadb orbymon < "$BASE/sql/udp_watch.sql"
echo "[OK] esquemas TCP/UDP disponíveis; instale os detectores separadamente para alimentar as janelas"
D=/var/lib/grafana/dashboards/orbymon
if [[ -d "$D" ]] && id grafana >/dev/null 2>&1; then
    TMP=$(mktemp)
    trap 'rm -f "$TMP"' EXIT
    CH=()
    [[ ! -f /etc/grafana/provisioning/datasources/orbyflow-clickhouse.yaml ]] || CH+=(--clickhouse)
    PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_port_investigation.py" --config /etc/orbymon/bidir.json --output "$TMP" "${CH[@]}"
    python3 -m json.tool "$TMP" >/dev/null
    install -o grafana -g grafana -m 0644 "$TMP" "$D/orbyflow-portas-scans.json"
    echo "[OK] Dashboard Portas, scans e investigação"
fi
if [[ -d "$D" ]]; then
    bash "$BASE/scripts/setup-dashboard-catalog.sh" "$@"
fi
RULES=/etc/orbymon/managed/scan-policy.json
if [[ ! -e "$RULES" ]]; then
    printf '%s\n' '{"horizontal_min":5,"vertical_min":8,"extra_ports":[],"known":[]}' | install -o orbymon-admin -g orbymon -m 0640 /dev/stdin "$RULES"
fi
mariadb orbymon < "$BASE/sql/investigation_cases.sql"
mariadb orbymon < "$BASE/sql/security_operations.sql"
mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_udp_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
systemctl restart orbymon-admin.service
systemctl is-active orbymon-admin.service
echo "Somente investigação; nenhuma alteração em mitigação, roteador ou coleta."
