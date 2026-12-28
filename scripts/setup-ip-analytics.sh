#!/usr/bin/env bash
# Fase 2: nao altera nfcapd, Huawei, firewall ou pipeline da Fase 1.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute com sudo" >&2; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"
START=1
SOURCE=huawei
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-start) START=0; shift ;;
    --source) SOURCE="${2:-}"; shift 2 ;;
    *) echo "Opcao desconhecida: $1" >&2; exit 2 ;;
  esac
done
[[ "$SOURCE" == huawei || "$SOURCE" == mikrotik ]] || {
  echo "--source deve ser huawei ou mikrotik" >&2; exit 2; }
UNIT="orbymon-ip-$SOURCE"
for bin in mariadb nfdump python3 systemctl runuser; do
  command -v "$bin" >/dev/null || { echo "Dependencia ausente: $bin" >&2; exit 1; }
done
[[ -x "$BASE/.venv/bin/python" ]] || { echo "Venv ausente: $BASE/.venv" >&2; exit 1; }
[[ -s /etc/orbymon/pipeline.env ]] || { echo "Fase 1 pipeline.env ausente" >&2; exit 1; }
mariadb orbymon -e "SELECT 1" >/dev/null
echo "=== Criando tabelas IP sem alterar schema existente ==="
mariadb orbymon < "$BASE/sql/ip_analytics.sql"
mariadb orbymon < "$BASE/sql/interface_names.sql"
# A rotina ip_analytics.prune() remove somente dados antigos destas duas tabelas.
# O instalador principal libera SELECT/INSERT/UPDATE ao usuario do pipeline,
# portanto DELETE deve ser concedido aqui em escopo minimo antes de iniciar o servico.
echo "=== Permissoes minimas para retencao IP ==="
DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
DB_USER=${DB_USER:-orbymon_writer}
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]] || { echo "ORBYMON_DB_USER invalido" >&2; exit 1; }
python3 "$BASE/scripts/db-access.py" --prepare writer --writer "$DB_USER"
mariadb <<SQL
GRANT DELETE ON orbymon.orby_ip_pairs_minute TO '$DB_USER'@'127.0.0.1';
GRANT DELETE ON orbymon.orby_ip_ingested_files TO '$DB_USER'@'127.0.0.1';
SQL
if (( START )); then
  echo "=== Validacao de arquivos do Huawei ==="
  runuser -u orbymon -- "$BASE/.venv/bin/python" -m fmn_filters.ip_analytics \
    --source "$SOURCE" --dry-run --max-files 2
else
  echo "Modo neutro: nao processar arquivos nem iniciar importador Huawei"
fi
echo "=== Configurando timer e servico Fase 2 ==="
install -m 0644 "$BASE/deploy/systemd/$UNIT.service" /etc/systemd/system/
install -m 0644 "$BASE/deploy/systemd/$UNIT.timer" /etc/systemd/system/
systemctl daemon-reload
if (( START )); then
  systemctl start "$UNIT.service"
  systemctl enable --now "$UNIT.timer"
fi
echo "=== Importando dashboard Grafana ==="
DASH_DIR=/var/lib/grafana/dashboards/orbymon
if [[ -d "$DASH_DIR" ]] && id grafana >/dev/null 2>&1; then
  DASH_FILE=orbyflow-ip-analytics.json
  [[ "$SOURCE" == mikrotik ]] && DASH_FILE=orbyflow-mikrotik-ip-analytics.json
  install -o grafana -g grafana -m 0644 \
    "$BASE/grafana/dashboards/$DASH_FILE" "$DASH_DIR/"
  systemctl try-restart grafana-server
  echo "Dashboard OrbyFlow - IPs, Redes e Interfaces importado por provisioning."
else
  echo "Diretorio Grafana ausente: execute setup-grafana.sh primeiro."
fi
echo "=== Verificacao ==="
if (( START )); then systemctl is-active "$UNIT.timer"; fi
mariadb orbymon -e \
  "SELECT COUNT(*) arquivos,COALESCE(SUM(flow_count),0) fluxos FROM orby_ip_ingested_files"
echo "Fase 2 preparada; importador $SOURCE $( (( START )) && echo ativo || echo nao iniciado )."
