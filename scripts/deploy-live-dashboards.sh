#!/usr/bin/env bash
# Atualiza os paineis OrbyFlow e a tabela de nomes de paises (orby_country_names).
# Sem reiniciar o Grafana, sem segredos e sem acoes em roteadores.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute como root/sudo" >&2; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"
D=/var/lib/grafana/dashboards/orbymon
# Usa URL configurada pelo operador para preparar investigações a partir
# dos rankings. Não infere IP/dominio de host ou sistema.
ADMIN_URL=""
EXPECT_URL=0
for arg in "$@"; do
  if [[ "$EXPECT_URL" == 1 ]]; then ADMIN_URL="$arg"; EXPECT_URL=0; continue; fi
  if [[ "$arg" == "--admin-url" ]]; then EXPECT_URL=1; fi
done
[[ "$EXPECT_URL" == 0 ]] || { echo "--admin-url sem valor" >&2; exit 2; }
if [[ -z "$ADMIN_URL" && -s /etc/orbymon/dashboard-admin-url ]]; then
  ADMIN_URL=$(head -n 1 /etc/orbymon/dashboard-admin-url)
fi
ADMIN_ARGS=()
[[ -z "$ADMIN_URL" ]] || ADMIN_ARGS+=(--admin-url "$ADMIN_URL")
DASHBOARDS="orbyflow-huawei-live.json orbyflow-overview.json orbyflow-ip-analytics.json orbyflow-mikrotik-ip-analytics.json orbyflow-cgnat.json orbyflow-f4-ataques.json orbyflow-reputacao.json orbyflow-cgnat-portas.json orbyflow-cgnat-assinantes.json orbyflow-ataques-originados.json orbyflow-alarmes.json orbyflow-c2-botnets.json orbyflow-grupos-asn.json orbyflow-analise-ataques.json"
if [[ -s /etc/orbymon/cgnat-outbound.json ]] && command -v mariadb >/dev/null && [[ $(mariadb orbymon -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='orby_cgnat_signal_summary'") == 1 ]]; then
  DASHBOARDS+=" orbyflow-cgnat-investigacao.json"
fi
# So publicar dashboard privado de atividade de portas apos instalar
# a tabela/view correspondentes (scripts/setup-cgnat-outbound.sh).
if command -v mariadb >/dev/null && [[ $(mariadb orbymon -NBe "SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA='orbymon' AND TABLE_NAME='orby_cgnat_port_activity_view'") == 1 ]]; then
  DASHBOARDS+=" orbyflow-cgnat-portas-observadas.json"
fi
[[ -d "$D" ]] || { echo "Diretorio Grafana ausente: $D" >&2; exit 1; }
id grafana >/dev/null || { echo "Usuario grafana ausente" >&2; exit 1; }
if command -v mariadb >/dev/null; then
  mariadb orbymon < "$BASE/sql/country_names.sql"
  echo "[OK] nomes de paises em portugues: $(mariadb orbymon -NBe 'SELECT COUNT(*) FROM orby_country_names')"
  # blocos do provedor usados pelos dashboards (nada fixo no SQL: serve para qualquer provedor)
  mariadb orbymon < "$BASE/sql/net_prefixes.sql"
  if [[ -s /etc/orbymon/pipeline.env && -s /etc/orbymon/bidir.json ]]; then
    DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d '"'"'"' ')
    for host in $(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'"); do
      mariadb -e "GRANT SELECT, INSERT, DELETE ON orbymon.orby_net_prefixes TO '$DB_USER'@'$host'"
    done
    id orbymon-admin >/dev/null 2>&1 && mariadb -e "GRANT SELECT, INSERT, DELETE ON orbymon.orby_net_prefixes TO 'orbymon_admin'@'127.0.0.1'" 2>/dev/null || true
    sudo -u orbymon env $(grep -v '^#' /etc/orbymon/pipeline.env | xargs) PYTHONPATH="$BASE/src" \
      "$BASE/.venv/bin/python" -m fmn_filters.net_prefixes --config /etc/orbymon/bidir.json
    # grupos de ASN/CDN (dashboard Trafego por grupo): editaveis no painel, pagina Grupos de ASN
    mariadb orbymon < "$BASE/sql/asn_groups.sql"
    for host in $(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$DB_USER'"); do
      mariadb -e "GRANT SELECT, INSERT, DELETE ON orbymon.orby_asn_group_members TO '$DB_USER'@'$host'"
      mariadb -e "GRANT SELECT ON orbymon.orby_asn_groups TO '$DB_USER'@'$host'"
    done
    if id orbymon-admin >/dev/null 2>&1; then
      mariadb -e "GRANT SELECT, INSERT, UPDATE, DELETE ON orbymon.orby_asn_groups TO 'orbymon_admin'@'127.0.0.1'" 2>/dev/null || true
      mariadb -e "GRANT SELECT, INSERT, DELETE ON orbymon.orby_asn_group_members TO 'orbymon_admin'@'127.0.0.1'" 2>/dev/null || true
    fi
    sudo -u orbymon env $(grep -v '^#' /etc/orbymon/pipeline.env | xargs) PYTHONPATH="$BASE/src" \
      "$BASE/.venv/bin/python" -m fmn_filters.asn_groups
    # ClickHouse ja instalado: cria a copia da tabela de grupos e libera o TRUNCATE dela para o pipeline
    UX=/etc/clickhouse-server/users.d/orbyflow.xml
    if [[ -s /etc/orbymon/clickhouse-admin.env && -f "$UX" ]]; then
      if ! grep -q orby_asn_group_members "$UX"; then
        sed -i 's#^\(\s*\)<query>GRANT TRUNCATE ON orbyflow.orby_net_prefixes</query>#&\n\1<query>GRANT TRUNCATE ON orbyflow.orby_asn_group_members</query>#' "$UX"
      fi
      PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" - <<'PY' || echo "[AVISO] ClickHouse: tabela de grupos nao criada (rode scripts/setup-clickhouse.sh)"
from pathlib import Path
from fmn_filters import clickhouse as ch
from fmn_filters.admin.config_store import read_env
c = ch.Client.from_env(read_env(Path("/etc/orbymon/clickhouse-admin.env")))
for sql in ch.schema(30, c.database):
    if "CREATE TABLE IF NOT EXISTS" in sql and "orby_asn_group_members" in sql:
        c.execute(sql)
print("[OK] ClickHouse: tabela de grupos de ASN")
PY
    fi
    # tabelas do dashboard C2 e botnets (vazias ate rodar scripts/setup-threat-intel.sh)
    mariadb orbymon < "$BASE/sql/threat_intel.sql"
    mariadb orbymon < "$BASE/sql/attack_analysis.sql"     # dashboard Analise de ataques (setup-attack-analysis.sh)
    # O painel Portas, scans e investigacao consulta estas tabelas diretamente.
    # CREATE IF NOT EXISTS evita grafico quebrado (1146) quando o dashboard
    # foi instalado antes dos modulos. NAO ativa timer/mitigacao.
    mariadb orbymon < "$BASE/sql/scan_watch.sql"
    mariadb orbymon < "$BASE/sql/udp_watch.sql"
    echo "[OK] tabelas de achados TCP/UDP asseguradas (sem ativar coletores)"

  fi
fi
# com o ClickHouse configurado (setup-clickhouse.sh), os dashboards de trafego leem dele
CH_DS=/etc/grafana/provisioning/datasources/orbyflow-clickhouse.yaml
# Renderiza o escopo local do dashboard ASN/CDN sem alterar os JSONs do repositorio.
TMP_DASH=$(mktemp -d)
trap 'rm -rf "$TMP_DASH"' EXIT
if [[ -s /etc/orbymon/bidir.json ]]; then
  CH_ARGS=()
  [[ ! -f "$CH_DS" ]] || CH_ARGS+=(--clickhouse)
  python3 "$BASE/grafana/build_asn_groups.py" --config /etc/orbymon/bidir.json \
    --output "$TMP_DASH/orbyflow-grupos-asn.json" "${CH_ARGS[@]}"
  PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_transit_networks.py" \
    --config /etc/orbymon/bidir.json --output "$TMP_DASH/orbyflow-redes-bgp.json" "${CH_ARGS[@]}"
  PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_transit_networks.py" \
    --config /etc/orbymon/bidir.json --output "$TMP_DASH/orbyflow-asns-monitorados.json" --by-asn "${CH_ARGS[@]}"
  # Painel Portas/scans é específico da fonte Huawei; em instâncias
  # MikroTik ou sem coleta não expor 12 painéis sem dados.
  SOURCE=$(python3 -c "import json; print(json.load(open('/etc/orbymon/bidir.json')).get('source','none'))")
  DASHBOARDS+=" orbyflow-redes-bgp.json orbyflow-asns-monitorados.json"
  if [[ "$SOURCE" == huawei ]]; then
    PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_port_investigation.py" \
      --config /etc/orbymon/bidir.json --output "$TMP_DASH/orbyflow-portas-scans.json" "${CH_ARGS[@]}" "${ADMIN_ARGS[@]}"
    MISSING=$(mariadb orbymon -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('orby_scan_findings','orby_scan_windows','orby_udp_findings','orby_udp_windows')")
    if [[ "$MISSING" == 4 ]]; then
      DASHBOARDS+=" orbyflow-portas-scans.json"
    else
      echo "[AVISO] painel Portas/scans nao publicado: esquemas TCP/UDP = $MISSING/4"
    fi
  else
    echo "[INFO] Sem painel Huawei de Portas/scans: source=$SOURCE"
  fi

fi
src_of() {
  if [[ -f "$TMP_DASH/$1" ]]; then echo "$TMP_DASH/$1"
  elif [[ -f "$CH_DS" && -f "$BASE/grafana/dashboards-clickhouse/$1" ]]; then echo "$BASE/grafana/dashboards-clickhouse/$1"
  else echo "$BASE/grafana/dashboards/$1"; fi
}
for name in $DASHBOARDS; do
  python3 -m json.tool "$(src_of "$name")" >/dev/null
done
# nomes antigos (orbymon-*.json): saem do provisionamento para nao duplicar os dashboards OrbyFlow
shopt -s nullglob
OLD=( "$D"/orbymon-*.json )
if (( ${#OLD[@]} )); then
  install -d -m 0750 /var/lib/orbymon/grafana-antigos
  mv -f "${OLD[@]}" /var/lib/orbymon/grafana-antigos/
  echo "[OK] ${#OLD[@]} dashboard(s) com nome antigo movido(s) para /var/lib/orbymon/grafana-antigos"
fi
shopt -u nullglob
for name in $DASHBOARDS; do
  SRC="$(src_of "$name")"
  DEST="$D/$name"
  if [[ -f "$DEST" ]] && ! cmp -s "$SRC" "$DEST"; then
    cp -a "$DEST" "$DEST.bak.$(date -u +%Y%m%dT%H%M%SZ)"
  fi
  install -o grafana -g grafana -m 0644 "$SRC" "$DEST"
  echo "[OK] $name$([[ "$SRC" == *dashboards-clickhouse* ]] && echo ' (ClickHouse)')"
done
# Passa fabricante CGNAT e URL do admin sem suposicoes: mesmo catalogo
# em reinstalacao, atualizacao da frota ou install.sh.
bash "$BASE/scripts/setup-dashboard-catalog.sh" "$@"
# Proteção dos painéis oficiais: a definição de provisionamento não
# permite salvar alterações pela UI. Não reiniciar Grafana de surpresa.
PROVIDER=/etc/grafana/provisioning/dashboards/orbymon.yml
PROVIDER_SRC="$BASE/grafana/provisioning/dashboards/orbymon.yml"
if [[ -f "$PROVIDER" && ! -L "$PROVIDER" ]] && ! cmp -s "$PROVIDER" "$PROVIDER_SRC"; then
  cp -p "$PROVIDER" "$PROVIDER.bak.$(date -u +%Y%m%dT%H%M%SZ)"
  install -m 0644 "$PROVIDER_SRC" "$PROVIDER"
  echo "[INFO] Provisionamento Grafana protegido atualizado. Reinicie grafana-server em janela autorizada para ativar allowUiUpdates=false."
fi
echo "Provisionamento: UIDs dos paineis ativos preservados. Grafana atualizara os arquivos em aproximadamente 30s."
echo "Coleta NetFlow, NTP, A10 e servicos inalterados."
