#!/usr/bin/env bash
# Atualizacao padrao de instalacoes existentes do OrbyFlow.
# --check: somente leitura; --apply: teste isolado, backup, fast-forward, migracoes.
# --dashboards: opcional; republica catálogo completo e paineis compativeis por fornecedor.
# Atualiza unidades padrao sem habilitar timers. --restrict-db requer revisao previa do plano.
set -euo pipefail
umask 077
BASE=/opt/orbymon
MODE=check
EXPECTED=""
DASHBOARDS=0
RESTRICT_DB=0
ADMIN_URL=""
for arg in "$@"; do
  case "$arg" in
    --check) MODE=check ;;
    --apply) MODE=apply ;;
    --expected=*) EXPECTED="${arg#*=}" ;;
    --dashboards) DASHBOARDS=1 ;;
    --restrict-db) RESTRICT_DB=1 ;;
    --admin-url=*) ADMIN_URL=$(printf '%s' "$arg" | cut -d= -f2-) ;;
    --help|-h)
      echo "Uso: bash update-fleet-safe.sh [--check|--apply] [--expected=SHA] [--dashboards] [--restrict-db] [--admin-url=https://HOST:8443]"
      exit 0 ;;
    *) echo "Opcao desconhecida: $arg" >&2; exit 2 ;;
  esac
done
[[ -d "$BASE/.git" || -f "$BASE/.git" ]] || { echo "Git ausente em $BASE" >&2; exit 1; }
cd "$BASE"
for cmd in git python3; do command -v "$cmd" >/dev/null || { echo "Falta $cmd" >&2; exit 1; }; done
BRANCH=$(git branch --show-current)
[[ "$BRANCH" == main ]] || {
  echo "Checkout em $BRANCH (nao main). Nenhuma alteracao. Revise commits locais." >&2
  exit 1
}
[[ -z "$(git status --porcelain)" ]] || {
  echo "Arquivos modificados ou nao rastreados; nenhuma alteracao."
  git status --short
  exit 1
}
LOCAL=$(git rev-parse HEAD)
REMOTE=$(git ls-remote origin refs/heads/main | awk 'NR==1 {print $1}')
[[ "$REMOTE" =~ ^[0-9a-f]{40}$ ]] || { echo "origin/main nao acessivel" >&2; exit 1; }
if [[ -n "$EXPECTED" && "$REMOTE" != "$EXPECTED" ]]; then
  echo "A main não corresponde ao commit aprovado. Atualização interrompida." >&2
  exit 1
fi
echo "=== ORBYFLOW — ATUALIZACAO PADRAO ==="
echo "Servidor: $(hostname)"
echo "Local: $LOCAL"
echo "GitHub main: $REMOTE"
if [[ -s /etc/orbymon/bidir.json ]]; then
  python3 - <<'PY'
import json
c=json.load(open("/etc/orbymon/bidir.json",encoding="utf-8"))
print("Fonte NetStream:",c.get("source","nao definido"))
PY
fi
for service in orbymon-admin.service orbymon-a10-nat.service orbymon-nfcapd@huawei.service; do
  if command -v systemctl >/dev/null; then
    echo "$service: $(systemctl is-active "$service" 2>/dev/null || true)"
  fi
done
if [[ "$MODE" == check ]]; then
  echo "[CHECK] Sem alteracoes. Use --apply ou --apply --dashboards"
  exit 0
fi
[[ "$EUID" -eq 0 ]] || { echo "--apply requer root" >&2; exit 1; }
# Uma instalação geral substituiria arquivos usados pelo observador temporário.
if [[ -e /etc/systemd/system/orbymon-admin.service.d/95-orbyflow-ui.conf ]] ||
   systemctl is-active --quiet orbyflow-soc-observer.service; then
  echo "Piloto ativo. Conclua a observação e reverta as interfaces piloto antes da instalação geral." >&2
  exit 1
fi
[[ -x "$BASE/.venv/bin/python" ]] || { echo "Venv nao existe" >&2; exit 1; }
command -v mariadb >/dev/null || { echo "MariaDB CLI ausente" >&2; exit 1; }
mariadb orbymon -NBe 'SELECT 1' >/dev/null || {
  echo "Banco orbymon indisponivel. Nenhuma alteracao." >&2; exit 1;
}
[[ "$DASHBOARDS" -eq 1 || -z "$ADMIN_URL" ]] || {
  echo "--admin-url exige --dashboards" >&2; exit 2;
}
if [[ "$DASHBOARDS" -eq 1 ]]; then
  [[ -d /var/lib/grafana/dashboards/orbymon ]] || {
    echo "Grafana ausente. Use --apply sem --dashboards" >&2; exit 1;
  }
  id grafana >/dev/null 2>&1 || { echo "Usuario grafana ausente" >&2; exit 1; }
  # Evita publicar dashboards A10 em provedores sem fornecedor identificado.
  VENDOR=unknown
  if [[ -s /etc/orbymon/dashboard-catalog.env ]]; then
    VENDOR=$(sed -n 's/^CGNAT_VENDOR=//p' /etc/orbymon/dashboard-catalog.env)
  elif [[ -s /root/.orbyflow-install-profile.json ]]; then
    VENDOR=$(python3 -c "import json;print(json.load(open('/root/.orbyflow-install-profile.json')).get('cgnat_vendor','unknown'))")
  fi
  case "$VENDOR" in
    a10|mikrotik|hillstone|none) echo "Fornecedor CGNAT: $VENDOR" ;;
    unknown) echo "[AVISO] CGNAT desconhecido: paineis A10 especificos nao serao publicados." ;;
    *) echo "Fabricante CGNAT invalido. Corrija o catalogo antes de publicar." >&2; exit 1 ;;
  esac
fi

echo "=== FETCH E VERIFICACAO DE FAST-FORWARD ==="
git fetch origin main
TARGET=$(git rev-parse refs/remotes/origin/main)
[[ "$TARGET" == "$REMOTE" ]] || {
  echo "Main mudou durante a verificacao; execute novamente" >&2; exit 1;
}
git merge-base --is-ancestor HEAD "$TARGET" || {
  echo "Main local divergiu; nao fazer reset/rebase automatico" >&2; exit 1;
}

echo "=== TESTE ISOLADO DA MAIN NOVA ==="
PREVIEW=$(mktemp -d /tmp/orbyflow-preflight-XXXXXX)
REVIEW="$PREVIEW/checkout"
cleanup() {
  if [[ -d "$REVIEW" ]]; then
    git -C "$BASE" worktree remove --force "$REVIEW" >/dev/null 2>&1 || true
  fi
  rmdir "$PREVIEW" >/dev/null 2>&1 || true
}
trap cleanup EXIT
git worktree add --detach "$REVIEW" "$TARGET" >/dev/null
(
  cd "$REVIEW"
  # O preflight nunca pode executar integrações que gravam no banco do servidor.
  export ORBYMON_TEST_DB=0
  bash scripts/check-nfdump-reader.sh
  for f in scripts/*.sh; do bash -n "$f"; done
  PYTHONPATH="$REVIEW/src" "$BASE/.venv/bin/python" -m unittest discover -s tests -q
)
echo "[OK] Testes unitarios e sintaxe Bash"

echo "=== BACKUP PRIVADO ==="
ARCHIVE=$(mktemp -d /root/orbyflow-fleet-XXXXXXXX)
chmod 0700 "$ARCHIVE"
echo "$LOCAL" > "$ARCHIVE/previous-commit.txt"
echo "$TARGET" > "$ARCHIVE/target-commit.txt"
if [[ -d /etc/orbymon ]]; then
  tar -C /etc -czf "$ARCHIVE/etc-orbymon.tar.gz" orbymon
fi
if [[ "$DASHBOARDS" -eq 1 ]]; then
  tar -C /var/lib/grafana/dashboards -czf "$ARCHIVE/grafana-orbymon.tar.gz" orbymon
fi
HAS_SAVED=$(mariadb orbymon -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='orbymon' AND table_name='orby_saved_filters'")
if [[ "$HAS_SAVED" == 1 ]]; then
  command -v mariadb-dump >/dev/null || {
    echo "mariadb-dump ausente; atualizacao bloqueada" >&2; exit 1;
  }
  mariadb-dump --single-transaction orbymon orby_saved_filters > "$ARCHIVE/orby_saved_filters.sql"
fi
# Incluir visualizacoes (e capturas historicas) no backup seguro.
if mariadb orbymon -NBe "SHOW TABLES LIKE 'orby_analysis_views'" | grep -qx orby_analysis_views; then
  mariadb-dump --single-transaction orbymon orby_analysis_views > "$ARCHIVE/orby_analysis_views.sql"
fi
if mariadb orbymon -NBe "SHOW TABLES LIKE 'orby_analysis_recent'" | grep -qx orby_analysis_recent; then
  mariadb-dump --single-transaction orbymon orby_analysis_recent > "$ARCHIVE/orby_analysis_recent.sql"
fi
# Casos SOC ja registrados e historico das decisoes sao dados persistentes
# importantes: antes de migrar, salvaguardar estas tabelas quando existirem.
SOC_BACKUP_TABLES=""
for table in orby_soc_cases orby_soc_case_observations orby_soc_case_decisions; do
  if mariadb orbymon -NBe "SHOW TABLES LIKE '$table'" | grep -qx "$table"; then
    SOC_BACKUP_TABLES="$SOC_BACKUP_TABLES $table"
  fi
done
if [[ -n "$SOC_BACKUP_TABLES" ]]; then
  mariadb-dump --single-transaction orbymon $SOC_BACKUP_TABLES > "$ARCHIVE/orby_soc_cases.sql"
fi
# Preserva o código usado antes da atualização, sem tocar nos dados históricos.
git archive --format=tar.gz -o "$ARCHIVE/previous-code.tar.gz" "$LOCAL"
(
  cd "$ARCHIVE"
  sha256sum -- *.txt *.tar.gz > SHA256SUMS
  for dump in *.sql; do
    if [[ -f "$dump" ]]; then sha256sum -- "$dump" >> SHA256SUMS; fi
  done
  sha256sum --check SHA256SUMS
)
echo "Backup: $ARCHIVE"

echo "=== ATUALIZAR MAIN SEM REBASE OU RESET ==="
# IMPORTANTE: nao executar checkout Git sob umask 077. Novos .py/.html
# ficariam com 0600 e o Gunicorn (usuario orbymon-admin) nao conseguiria
# importar fmn_filters.admin.app. Manter arquivos de backup restritos.
umask 022
git merge --ff-only "$TARGET"
umask 077
[[ "$(git rev-parse HEAD)" == "$TARGET" ]] || { echo "SHA incorreto" >&2; exit 1; }

echo "=== VALIDAR LEITURA DO CODIGO PELOS SERVICOS ==="
# Apenas arquivos do codigo e templates. NUNCA abrir /etc/orbymon,
# .venv, senhas, bancos, logs ou arquivos privados do servidor.
find "$BASE/src" -type d -exec chmod a+rx {} +
find "$BASE/src" -type f \( -name '*.py' -o -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.svg' -o -name '*.png' \) -exec chmod a+r {} +
if command -v runuser >/dev/null && systemctl cat orbymon-admin.service >/dev/null 2>&1; then
  ADMIN_USER=$(systemctl show orbymon-admin.service -p User --value)
  if [[ -n "$ADMIN_USER" ]]; then
    runuser -u "$ADMIN_USER" -- test -r "$BASE/src/fmn_filters/admin/app.py" || {
      echo "ERRO: $ADMIN_USER nao consegue ler o codigo Admin. Nao reiniciar painel." >&2
      exit 1
    }
  fi
fi

echo "=== MIGRACOES IDPOTENTES ==="
bash "$BASE/scripts/setup-flow-integrity.sh"
for sql in saved_filters.sql analysis_views.sql scan_watch.sql udp_watch.sql investigation_cases.sql security_operations.sql soc_cases.sql; do
  mariadb orbymon < "$BASE/sql/$sql"
done
# O proprio coletor/simulador usa o usuario de /etc/orbymon/pipeline.env.
# Restringir os grants a estas tabelas, sem acesso a NAT ou Telegram.
SOC_DB_USER=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' " | head -n 1)
[[ "$SOC_DB_USER" =~ ^[A-Za-z0-9_]+$ ]] || {
  echo "Usuario SOC do pipeline invalido." >&2; exit 1;
}
SOC_DB_HOSTS=$(mariadb -NBe "SELECT Host FROM mysql.user WHERE User='$SOC_DB_USER'")
[[ -n "$SOC_DB_HOSTS" ]] || { echo "Usuario do pipeline ausente no MariaDB." >&2; exit 1; }
while IFS= read -r host; do
  [[ "$host" =~ ^[A-Za-z0-9_.:%-]+$ ]] || { echo "Host MariaDB invalido" >&2; exit 1; }
  for table in orby_soc_cases orby_soc_case_observations orby_soc_case_decisions; do
    mariadb -e "GRANT SELECT,INSERT,UPDATE ON orbymon.$table TO '$SOC_DB_USER'@'$host'"
  done
done <<< "$SOC_DB_HOSTS"
if [[ "$(mariadb -NBe "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_admin' AND Host='127.0.0.1'")" == 1 ]]; then
  mariadb -e "GRANT SELECT, INSERT, UPDATE, DELETE ON orbymon.orby_analysis_views TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT, UPDATE, DELETE ON orbymon.orby_analysis_recent TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_udp_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT, UPDATE ON orbymon.orby_soc_cases TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_soc_case_observations TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_soc_case_decisions TO 'orbymon_admin'@'127.0.0.1'"
fi

echo "=== VALIDAR SCHEMA SOC NA CONEXAO REAL DO PIPELINE ==="
# O comando "mariadb orbymon" usa o socket local. O pipeline usa host/porta
# de /etc/orbymon/pipeline.env (TCP): podem ser instancias diferentes!
# Nao considerar o deploy bem sucedido sem a validacao do endpoint real.
if ! systemd-run --wait --pipe --collect \
    -p User=orbymon -p Group=orbymon \
    -p WorkingDirectory=/opt/orbymon \
    -p EnvironmentFile=/etc/orbymon/pipeline.env \
    -p Environment=PYTHONPATH=/opt/orbymon/src \
    /opt/orbymon/.venv/bin/python -m fmn_filters.soc_db_verify; then
  echo "ERRO: schema SOC ausente/inacessivel na conexao do pipeline." >&2
  echo "Nao execute --sync-cases. Compare o endpoint do pipeline e o MariaDB CLI local." >&2
  exit 1
fi

echo "=== PROVISIONAR NOTIFICADOR PASSIVO SEM ATIVAR ==="
bash "$BASE/scripts/setup-scan-notify.sh" --prepare

if [[ "$DASHBOARDS" -eq 1 ]]; then
  echo "=== PUBLICAR TODOS OS DASHBOARDS DA INSTALACAO ==="
  # Uma unica rotina oficial para servidores existentes e instalacoes novas:
  # tabelas requeridas, dashboards MariaDB/ClickHouse, grupos, BGP, scans e Central.
  # Nao ativa timers, nao altera NAT ou roteadores.
  if [[ -n "$ADMIN_URL" ]]; then
    bash "$BASE/scripts/deploy-live-dashboards.sh" --cgnat "$VENDOR" --admin-url "$ADMIN_URL"
  else
    bash "$BASE/scripts/deploy-live-dashboards.sh" --cgnat "$VENDOR"
  fi
fi
bash "$BASE/scripts/setup-passive-soc.sh" --update "$ARCHIVE"
if (( RESTRICT_DB )); then
  python3 "$BASE/scripts/db-access.py" --writer "$SOC_DB_USER" --restrict "$ARCHIVE/restore-db-access.sql"
  echo "Permissões anteriores: $ARCHIVE/restore-db-access.sql"
else
  echo "Permissões gerais preservadas. Revise o plano db-access.py antes de usar --restrict-db."
fi
if systemctl is-active --quiet orbymon-admin.service; then
  systemctl restart orbymon-admin.service
  systemctl is-active --quiet orbymon-admin.service || {
    echo "Painel falhou apos restart. Consulte journalctl -u orbymon-admin." >&2; exit 1;
  }
else
  echo "[INFO] Painel admin inativo/ausente; nao ativado automaticamente."
fi
echo "=== FINAL ==="
git log -1 --oneline
echo "Backup: $ARCHIVE"
echo "[OK] Codigo e esquemas atualizados. Nao alterou estado de coleta, BNG, NAT ou mitigacao."
echo "[AVISO] Unidades temporizadas existentes passarao a usar o novo codigo em execucoes futuras."
