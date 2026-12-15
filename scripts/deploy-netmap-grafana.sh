#!/usr/bin/env bash
# No restart of Grafana, collectors, MariaDB or router changes.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]]
[[ $# -eq 1 ]] && [[ "$1" == --private-ips || "$1" == --public-only ]] || {
  echo "Uso: $0 --private-ips | --public-only"
  exit 2
}
BASE="$(cd "$(dirname "$0")/.." && pwd)"
D=/var/lib/grafana/dashboards/orbymon
[[ -d "$D" && -s /etc/orbymon/cgnat-outbound.json ]]
[[ $(mariadb -NBe "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon_private' AND TABLE_NAME='orby_cgnat_private_windows'") == 1 ]]
[[ $(mariadb -NBe "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_grafana' AND Host='127.0.0.1'") == 1 ]]
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# Verify actual datasource credentials and privilege boundary, not just DBA access.
PASS=$(sed -n 's/^ORBYMON_GRAFANA_DB_PASSWORD=//p' /etc/orbymon/grafana.env | head -n 1)
[[ "$PASS" =~ ^[a-f0-9]{48}$ ]] || { echo "Credenciais Grafana fora do padrão instalado; confira manualmente." >&2; exit 1; }
printf '[client]\nuser=orbymon_grafana\npassword=%s\nhost=127.0.0.1\nprotocol=TCP\n' "$PASS" > "$TMP/client.cnf"
unset PASS
G=(mariadb --defaults-extra-file="$TMP/client.cnf" -N)
"${G[@]}" -e "SELECT 1" >/dev/null
for TABLE in orby_netmap_versions orby_cgnat_private_windows; do
  if "${G[@]}" -e "SELECT 1 FROM orbymon_private.$TABLE LIMIT 1" >/dev/null 2>&1; then
    echo "Grafana possui acesso direto a tabela privada $TABLE; revise grants existentes antes de prosseguir." >&2
    exit 1
  fi
done
ARGS=()
if [[ "$1" == --private-ips ]]; then
  echo "ATENCAO: usuarios com acesso ao datasource Grafana poderao consultar os IPs privados das views resumidas."
  ARGS+=(--private-ips)
fi
python3 "$BASE/grafana/build_netmap_dashboard.py" "${ARGS[@]}" --output "$TMP/orbyflow-cgnat-netmap.json"
python3 -m json.tool "$TMP/orbyflow-cgnat-netmap.json" >/dev/null
mariadb < "$BASE/sql/cgnat_netmap_grafana.sql"
# Create and execute real SQL checks before modifying dashboard permissions.
mariadb -e "
SELECT bucket_end,if_index,eligible_records,mapped_records,signals,validity FROM orbymon.orby_netmap_window_metrics ORDER BY bucket_end DESC LIMIT 3;
SELECT COUNT(*) AS rank_rows_recent FROM orbymon_private.orby_netmap_grafana_rank WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 10 MINUTE;
SELECT COUNT(*) AS destination_rows_recent FROM orbymon_private.orby_netmap_grafana_destinations WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 10 MINUTE;
SELECT COUNT(*) AS group_rows_recent FROM orbymon_private.orby_netmap_grafana_groups WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 10 MINUTE;"
mariadb -e "GRANT SELECT ON orbymon.orby_netmap_window_metrics TO 'orbymon_grafana'@'127.0.0.1'"
for VIEW in orby_netmap_grafana_rank orby_netmap_grafana_destinations orby_netmap_grafana_groups; do
  if [[ "$1" == --private-ips ]]; then
    mariadb -e "GRANT SELECT ON orbymon_private.$VIEW TO 'orbymon_grafana'@'127.0.0.1'"
  else
    if [[ $(mariadb -NBe "SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES WHERE TABLE_SCHEMA='orbymon_private' AND TABLE_NAME='$VIEW' AND PRIVILEGE_TYPE='SELECT' AND GRANTEE=CONCAT(QUOTE('orbymon_grafana'),'@',QUOTE('127.0.0.1'))") != 0 ]]; then
      mariadb -e "REVOKE SELECT ON orbymon_private.$VIEW FROM 'orbymon_grafana'@'127.0.0.1'"
    fi
  fi
done
"${G[@]}" -e "SELECT 1 FROM orbymon.orby_netmap_window_metrics LIMIT 1" >/dev/null
for VIEW in orby_netmap_grafana_rank orby_netmap_grafana_destinations orby_netmap_grafana_groups; do
  if [[ "$1" == --private-ips ]]; then
    "${G[@]}" -e "SELECT 1 FROM orbymon_private.$VIEW LIMIT 1" >/dev/null
  elif "${G[@]}" -e "SELECT 1 FROM orbymon_private.$VIEW LIMIT 1" >/dev/null 2>&1; then
    echo "Grafana ainda tem acesso a $VIEW por grants adicionais; revise as permissões." >&2
    exit 1
  fi
done
ARCH="/var/lib/orbymon/grafana-catalog-archive/$(date -u +%Y%m%dT%H%M%SZ)-$$"
install -d -m 0700 "$ARCH"
[[ ! -f "$D/orbyflow-cgnat-netmap.json" ]] || cp -p "$D/orbyflow-cgnat-netmap.json" "$ARCH/"
install -o grafana -g grafana -m 0644 "$TMP/orbyflow-cgnat-netmap.json" "$D/"
bash "$BASE/scripts/setup-dashboard-catalog.sh"
echo "NETMAP Grafana atualizado ($1). Recarregamento automatico pelo provider."
