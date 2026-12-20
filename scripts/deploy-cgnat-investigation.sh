#!/usr/bin/env bash
# Targeted deploy: does not reinstall Grafana, change dimensions, or restart collectors.
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
D=/var/lib/grafana/dashboards/orbymon
[[ -d "$D" && -s /etc/orbymon/cgnat-outbound.json ]]
[[ $(mariadb orbymon -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('orby_cgnat_signal_summary','orby_cgnat_window_status')") == 2 ]]
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
ADMIN_ARGS=()
if [[ -s /etc/orbymon/dashboard-admin-url ]]; then
  ADMIN_ARGS=(--admin-url "$(head -n 1 /etc/orbymon/dashboard-admin-url)")
fi
CH=(); FOLDER=dashboards
if [[ -f /etc/grafana/provisioning/datasources/orbyflow-clickhouse.yaml ]]; then
  CH+=(--clickhouse); FOLDER=dashboards-clickhouse
fi
cp "$BASE/grafana/$FOLDER/orbyflow-cgnat-investigacao.json" "$TMP/"
if [[ -s /etc/orbymon/bidir.json ]]; then
  PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_port_investigation.py" \
    --config /etc/orbymon/bidir.json --output "$TMP/orbyflow-portas-scans.json" "${CH[@]}" "${ADMIN_ARGS[@]}"
fi
STAMP=$(date -u +%Y%m%dT%H%M%SZ)-$$
ARCH="/var/lib/orbymon/grafana-catalog-archive/$STAMP"
install -d -m 0700 "$ARCH"
for f in "$TMP"/*.json; do
  python3 -m json.tool "$f" >/dev/null
done
for f in "$TMP"/*.json; do
  name=$(basename "$f")
  [[ ! -f "$D/$name" ]] || cp -p "$D/$name" "$ARCH/"
  install -o grafana -g grafana -m 0644 "$f" "$D/$name"
done
bash "$BASE/scripts/setup-dashboard-catalog.sh"
echo "Dashboards atualizadas; Grafana recarrega por provisionamento. Sem reiniciar banco ou coletor."
