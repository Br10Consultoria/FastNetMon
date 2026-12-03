#!/usr/bin/env bash
# Organiza apenas provisionamento Grafana. Arquivos ocultados ficam fora do provider e podem ser restaurados.
set -euo pipefail
[[ $EUID -eq 0 ]]
BASE="$(cd "$(dirname "$0")/.." && pwd)"
D=/var/lib/grafana/dashboards/orbymon
STATE=/etc/orbymon/dashboard-catalog.env
VENDOR=unknown
if [[ -f "$STATE" ]]; then
    VENDOR=$(sed -n 's/^CGNAT_VENDOR=//p' "$STATE")
elif [[ -f /root/.orbyflow-install-profile.json ]]; then
    VENDOR=$(python3 -c 'import json; print(json.load(open("/root/.orbyflow-install-profile.json")).get("cgnat_vendor","unknown"))')
fi
if [[ $# -gt 0 ]]; then
    [[ $# -eq 2 && "$1" == --cgnat ]] || { echo "Uso: $0 [--cgnat a10|mikrotik|hillstone|none|unknown]"; exit 2; }
    VENDOR="$2"
fi
case "$VENDOR" in a10|mikrotik|hillstone|none|unknown) ;; *) exit 2;; esac
[[ -d "$D" ]]
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
ARCH=/var/lib/orbymon/grafana-catalog-archive
install -d -m 0700 "$ARCH"
# Read archived originals too, so switching vendor restores dashboards.
mkdir "$TMP/input" "$TMP/output"
for f in "$ARCH"/*.json "$D"/*.json; do
    [[ -f "$f" ]] || continue
    cp "$f" "$TMP/input/"
done
CH=()
[[ ! -f /etc/grafana/provisioning/datasources/orbyflow-clickhouse.yaml ]] || CH+=(--clickhouse)
python3 "$BASE/grafana/organize_dashboards.py" --directory "$TMP/input" --output "$TMP/output" --vendor "$VENDOR" "${CH[@]}"
# Preserve originals before any modification. Never delete flow or custom dashboard files.
STAMP=$(date -u +%Y%m%dT%H%M%SZ)-$$
install -d -m 0700 "$ARCH/$STAMP"
for f in "$TMP/output"/*.json; do
    name=$(basename "$f")
    [[ ! -f "$D/$name" ]] || cp -p "$D/$name" "$ARCH/$STAMP/"
    case "$name" in
      orbyflow-huawei-live.json|orbyflow-ip-analytics.json)
        [[ -s "$D/orbyflow-huawei-consolidado.json" ]] || { echo "Consolidado ausente; originais preservados"; exit 1; }
        install -m 0600 "$f" "$ARCH/$name"; rm -f "$D/$name";;
      orbyflow-cgnat-portas.json|orbyflow-cgnat-assinantes.json)
        if [[ "$VENDOR" == a10 || "$VENDOR" == unknown ]]; then
          install -o grafana -g grafana -m 0644 "$f" "$D/$name"
        else
          install -m 0600 "$f" "$ARCH/$name"; rm -f "$D/$name"
        fi;;
      *) install -o grafana -g grafana -m 0644 "$f" "$D/$name";;
    esac
done
printf 'CGNAT_VENDOR=%s\n' "$VENDOR" > "$STATE"
chmod 0600 "$STATE"
echo "Catalogo: CGNAT=$VENDOR. Originais em $ARCH/$STAMP. Nenhuma alteracao de coleta."
