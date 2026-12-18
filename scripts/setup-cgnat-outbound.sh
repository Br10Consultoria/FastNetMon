#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
cd /opt/orbymon
# Explicit local interface selection; do not assume pre-NAT or other customers.
if [[ ! -e /etc/orbymon/cgnat-outbound.json ]]; then
  [[ $# -ge 1 && $# -le 3 && "$1" =~ ^[0-9]+$ ]] || { echo "Uso: $0 ifIndex [--pool CIDR | CIDR de infraestrutura]"; exit 1; }
  if [[ $# -eq 3 && "$2" != "--pool" || $# -eq 2 && "$2" == "--pool" ]]; then
      echo "Uso: $0 ifIndex --pool CIDR"; exit 1
  fi
  PYTHONPATH=src .venv/bin/python - "$1" "${2:-}" "${3:-}" <<'PY' | install -o root -g orbymon -m 0644 /dev/stdin /etc/orbymon/cgnat-outbound.json
import json,sys
from fmn_filters.cgnat_outbound import validate
cfg=dict(zone="America/Bahia",interfaces=[dict(index=int(sys.argv[1]),side="input_if",face=1,role="post_nat",name="CGN-IN")],infrastructure=[])
if sys.argv[2]=="--pool":
    cfg["cgnat_pools"]=[sys.argv[3]]
elif sys.argv[2]:
    cfg["infrastructure"]=[sys.argv[2]]
print(json.dumps(validate(cfg),indent=2))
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
  mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.orby_cgnat_signal_summary TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon_private.orby_cgnat_private_windows TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon_private.orby_cgnat_port_activity TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon_private.orby_cgnat_port_destinations TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT ON orbymon_private.orby_netmap_versions TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT ON orbymon.orby_ip_ingested_files TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT,INSERT,UPDATE ON orbymon.orby_cgnat_port_notify_state TO '$DB_USER'@'$host'"
  mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_port_activity_view TO '$DB_USER'@'$host'"
done <<< "$HOSTS"
mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_outbound_windows TO 'orbymon_admin'@'127.0.0.1'"
mariadb -e "GRANT SELECT ON orbymon_private.orby_cgnat_private_windows TO 'orbymon_admin'@'127.0.0.1'"
mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_port_activity_view TO 'orbymon_admin'@'127.0.0.1'"
mariadb -e "GRANT SELECT ON orbymon_private.orby_cgnat_port_destinations TO 'orbymon_admin'@'127.0.0.1'"
mariadb -e "GRANT SELECT,INSERT ON orbymon_private.orby_netmap_versions TO 'orbymon_admin'@'127.0.0.1'"
# Migrate the existing reviewed local snapshot only with explicit approval.
if [[ "${ORBYMON_NETMAP_KEEP_REVIEWED:-0}" == 1 && -s /etc/orbymon/netmap-reviewed.json ]]; then
  PYTHONPATH=src .venv/bin/python - <<'PY' | mariadb
import json
from pathlib import Path
from datetime import timezone
from fmn_filters.netmap_versions import validate_candidate
from fmn_filters.netmap_lookup import parse_time
from fmn_filters.cgnat_outbound import load,effective_pools
from fmn_filters.bidir_config import read_config,load_profile
obj=json.loads(Path("/etc/orbymon/netmap-reviewed.json").read_text())
obj["valid_until"]=None
pools=effective_pools(load(),load_profile(read_config("/etc/orbymon/bidir.json")))
info=validate_candidate(obj,pools)
start=parse_time(obj["valid_from"]).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
body=json.dumps(obj,ensure_ascii=False).encode().hex()
print("INSERT INTO orbymon_private.orby_netmap_versions(effective_utc,created_by,rule_count,body) "
      "SELECT '%s','migration-reviewed',%d,CONVERT(UNHEX('%s') USING utf8mb4) "
      "WHERE NOT EXISTS (SELECT 1 FROM orbymon_private.orby_netmap_versions);"%(start,info["rules"],body))
PY
fi
# Existing Grafana installations use this read-only account. Do not grant access
# to detailed NAT evidence here, or change unrelated datasource permissions.
if [[ $(mariadb -NBe "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_grafana' AND Host='127.0.0.1'") == 1 ]]; then
  mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_signal_summary TO 'orbymon_grafana'@'127.0.0.1'"
  mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_window_status TO 'orbymon_grafana'@'127.0.0.1'"
  mariadb -e "GRANT SELECT ON orbymon.orby_cgnat_port_activity_view TO 'orbymon_grafana'@'127.0.0.1'"
fi
install -m 0644 deploy/systemd/orbymon-cgnat-outbound.{service,timer} deploy/systemd/orbymon-cgnat-snmp.{service,timer} deploy/systemd/orbymon-cgnat-notify.{service,timer} deploy/systemd/orbymon-cgnat-zabbix.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl restart orbymon-admin.service
echo "Instalado. Execute o teste antes de ativar o timer. Nenhuma alteracao de roteador."
