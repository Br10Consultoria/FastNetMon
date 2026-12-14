#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
cd /opt/orbymon
# Explicit local interface selection; do not assume pre-NAT or other customers.
if [[ ! -e /etc/orbymon/cgnat-outbound.json ]]; then
  [[ $# -ge 1 && $# -le 2 && "$1" =~ ^[0-9]+$ ]] || { echo "Uso: $0 ifIndex [IP/CIDR de infraestrutura confirmado]"; exit 1; }
  PYTHONPATH=src .venv/bin/python - "$1" "${2:-}" <<'PY' | install -o root -g orbymon -m 0644 /dev/stdin /etc/orbymon/cgnat-outbound.json
import json,sys
from fmn_filters.cgnat_outbound import validate
print(json.dumps(validate(dict(zone="America/Bahia",interfaces=[dict(index=int(sys.argv[1]),side="input_if",face=1,role="post_nat",name="CGN-IN")],infrastructure=[sys.argv[2]] if sys.argv[2] else [])),indent=2))
PY
fi
PYTHONPATH=src .venv/bin/python -c 'from fmn_filters.cgnat_outbound import load; load()'
mariadb orbymon < sql/cgnat_outbound.sql
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]]
HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'")
[[ -n "$HOSTS" ]]
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]]
  mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.orby_cgnat_outbound_windows TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT ON orbymon.orby_ip_ingested_files TO '$DB_USER'@'$host'"
done <<< "$HOSTS"
mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_outbound_windows TO 'orbymon_admin'@'127.0.0.1'"
install -m 0644 deploy/systemd/orbymon-cgnat-outbound.{service,timer} deploy/systemd/orbymon-cgnat-snmp.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl restart orbymon-admin.service
echo "Instalado. Execute o teste antes de ativar o timer. Nenhuma alteracao de roteador."
