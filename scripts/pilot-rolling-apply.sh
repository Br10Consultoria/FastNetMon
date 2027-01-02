#!/bin/bash
# Apenas no piloto Huawei. Descarta os históricos não particionados de F4 e tráfego.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$EUID" = 0
test "${1:-}" = apply-reset || { echo "Esperado apply-reset"; exit 1; }
exec 9>/run/orbyflow-install-rolling.lock
flock -n 9
py=/opt/orbymon/.venv/bin/python
previous=orbyflow-release-f2-v4.service
soc=orbyflow-soc-observer.service
traffic=orbymon-traffic-huawei
running() {
    local state
    state=$(systemctl show "$1" -p ActiveState --value) || exit 1
    case "$state" in
        inactive|failed) return 1 ;;
        *) return 0 ;;
    esac
}
echo "Aguardando a liberação anterior da F2"
while running "$previous"; do sleep 30; done
journalctl -u "$previous" --no-pager -o cat | grep -Fx 'Remoção concluída' || {
    echo "Sem confirmação da remoção anterior. Revisar a reserva F2."
    exit 1
}
date -u
df -h / /srv/orbyflow-data
for unit in mariadb clickhouse-server "$soc" orbymon-a10-nat orbymon-retention.timer; do
    systemctl is-active "$unit"
done
before=$(systemctl show "$soc" -p InvocationID --value)
test -n "$before"
"$py" -IBu scripts/pilot-rolling.py check
"$py" -IBu scripts/pilot-rolling.py apply-reset
systemctl is-active orbyflow-pilot-rolling.timer
systemctl start orbyflow-pilot-rolling.service
df -h / /srv/orbyflow-data
if test -f "/run/systemd/system/$traffic.service.d/95-orbyflow-traffic-pack.conf"; then
    echo "Encerrando piloto temporário de tráfego. Lotes compactados preservados."
    (
        if systemctl is-active --quiet "$traffic.timer"; then
            trap 'systemctl start "$traffic.timer"' EXIT
            systemctl stop "$traffic.timer"
        fi
        end=$((SECONDS+300))
        while running "$traffic.service"; do
            if ((SECONDS >= end)); then echo "Importador ocupado"; exit 1; fi
            sleep 3
        done
        "$py" -IBu scripts/pilot-traffic-pack.py rollback
    )
fi
echo "Conferindo novos lotes em até cinco minutos"
recent() {
    mariadb -N -B orbymon -e "
    SET SESSION max_statement_time=8;
    SELECT COALESCE((SELECT bucket_utc FROM orby_ip_pairs_minute FORCE INDEX(PRIMARY)
      WHERE source='huawei' AND bucket_utc<=UTC_TIMESTAMP() ORDER BY bucket_utc DESC LIMIT 1), 'vazio')
    UNION ALL SELECT COALESCE((SELECT bucket_utc FROM orby_flow_minute FORCE INDEX(PRIMARY)
      WHERE source='huawei' AND bucket_utc<=UTC_TIMESTAMP() ORDER BY bucket_utc DESC LIMIT 1), 'vazio')
    UNION ALL SELECT COALESCE((SELECT bucket_utc FROM orby_traffic_minute FORCE INDEX(PRIMARY)
      WHERE bucket_utc<=UTC_TIMESTAMP() ORDER BY bucket_utc DESC LIMIT 1), 'vazio');"
}
initial=$(recent)
echo "UTC inicial F2, F4, tráfego"
echo "$initial"
ok=0
for n in {1..10}; do
    sleep 30
    current=$(recent)
    if paste <(echo "$initial") <(echo "$current") | awk -F '\t' '
        $2=="vazio" || ($1!="vazio" && $2<=$1) {bad=1}
        END {exit (bad || NR!=3)}'; then
        ok=1
        break
    fi
done
echo "UTC final F2, F4, tráfego"
echo "$current"
python3 -IB scripts/pilot-storage-review.py --disk-only
systemctl is-active "$soc"
test "$before" = "$(systemctl show "$soc" -p InvocationID --value)"
echo "Observador preservado"
if ((ok==0)); then echo "Revisar coletores. Nem todas as tabelas avançaram."; exit 2; fi
echo "Rotação instalada e novos lotes observados nas três tabelas"
