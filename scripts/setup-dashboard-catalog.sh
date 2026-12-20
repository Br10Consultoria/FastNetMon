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
# A Central Grafana não conhece a URL pública do admin; nunca inferir host/IP.
# Configurável uma vez; execuções posteriores preservam o valor.
ADMIN_URL_FILE=/etc/orbymon/dashboard-admin-url
ADMIN_URL=""
[[ ! -s "$ADMIN_URL_FILE" ]] || ADMIN_URL=$(head -n 1 "$ADMIN_URL_FILE")
while [[ $# -gt 0 ]]; do
    case "$1" in
        --cgnat)
            [[ $# -ge 2 ]] || { echo "--cgnat exige fabricante" >&2; exit 2; }
            VENDOR="$2"
            shift 2 ;;
        --admin-url)
            [[ $# -ge 2 ]] || { echo "--admin-url exige HTTPS do painel" >&2; exit 2; }
            ADMIN_URL="$2"
            shift 2 ;;
        *) echo "Parametro invalido: $1" >&2; exit 2 ;;
    esac
done
# Mesmo ao rodar sem URL, não publica links inventados.
if [[ -n "$ADMIN_URL" ]]; then
    python3 - "$ADMIN_URL" <<'PY'
from urllib.parse import urlsplit
import sys,re
u=sys.argv[1]
p=urlsplit(u)
if (not u or len(u)>240 or any(c.isspace() or ord(c)<32 or ord(c)==127 or ord(c)==92 or c in "<>()[]" for c in u)
        or p.scheme!="https" or not p.hostname or p.username or p.password or p.query or p.fragment
        or ".." in p.path):
    sys.exit("URL admin invalida: use https://host:8443 sem credenciais")
try:
    if p.port is not None and not 1 <= p.port <= 65535:
        raise ValueError()
except ValueError:
    sys.exit("Porta admin invalida")
PY
    printf '%s\n' "$ADMIN_URL" > "$ADMIN_URL_FILE"
    chmod 0600 "$ADMIN_URL_FILE"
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
# Não expor painel de Portas/scans Huawei em instâncias sem coletor Huawei.
SOURCE=none
if [[ -s /etc/orbymon/bidir.json ]]; then
    SOURCE=$(python3 -c "import json;print(json.load(open('/etc/orbymon/bidir.json')).get('source','none'))")
fi
if [[ "$SOURCE" != huawei ]]; then
    rm -f "$TMP/input/orbyflow-portas-scans.json"
fi
CH=()
[[ ! -f /etc/grafana/provisioning/datasources/orbyflow-clickhouse.yaml ]] || CH+=(--clickhouse)
ADMIN_ARGS=()
[[ -z "$ADMIN_URL" ]] || ADMIN_ARGS+=(--admin-url "$ADMIN_URL")
# Não mostrar o dashboard de coleta MikroTik quando o coletor não está ativo.
if ! systemctl is-active --quiet orbymon-nfcapd@mikrotik.service; then
    ADMIN_ARGS+=(--mikrotik-inactive)
fi
python3 "$BASE/grafana/organize_dashboards.py" --directory "$TMP/input" --output "$TMP/output" --vendor "$VENDOR" "${CH[@]}" "${ADMIN_ARGS[@]}"
# Preserve originals before any modification. Never delete flow or custom dashboard files.
STAMP=$(date -u +%Y%m%dT%H%M%SZ)-$$
install -d -m 0700 "$ARCH/$STAMP"
if [[ "$SOURCE" != huawei && -f "$D/orbyflow-portas-scans.json" ]]; then
    # Painel antigo pode ter sido publicado quando a fonte era Huawei.
    # Preservar no arquivo com timestamp e retirar do provider atual.
    cp -p "$D/orbyflow-portas-scans.json" "$ARCH/$STAMP/"
    rm -f "$D/orbyflow-portas-scans.json"
fi
for f in "$TMP/output"/*.json; do
    name=$(basename "$f")
    [[ ! -f "$D/$name" ]] || cp -p "$D/$name" "$ARCH/$STAMP/"
    case "$name" in
      orbyflow-huawei-live.json|orbyflow-ip-analytics.json)
        [[ -s "$D/orbyflow-huawei-consolidado.json" ]] || { echo "Consolidado ausente; originais preservados"; exit 1; }
        install -m 0600 "$f" "$ARCH/$name"; rm -f "$D/$name";;
      orbyflow-cgnat-portas.json|orbyflow-cgnat-assinantes.json)
        if [[ "$VENDOR" == a10 ]]; then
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
