#!/usr/bin/env bash
# Atualizacao padrao de instalacoes existentes do OrbyFlow.
# --check: somente leitura; --apply: teste isolado, backup, fast-forward, migracoes.
# --dashboards: opcional; publica apenas dashboard Huawei quando aplicavel e catalogo.
# Nao altera configuracao de roteadores, pools CGNAT, timers ou mitigacao.
set -euo pipefail
umask 077
BASE=/opt/orbymon
MODE=check
DASHBOARDS=0
ADMIN_URL=""
for arg in "$@"; do
  case "$arg" in
    --check) MODE=check ;;
    --apply) MODE=apply ;;
    --dashboards) DASHBOARDS=1 ;;
    --admin-url=*) ADMIN_URL=$(printf '%s' "$arg" | cut -d= -f2-) ;;
    --help|-h)
      echo "Uso: bash update-fleet-safe.sh [--check|--apply] [--dashboards] [--admin-url=https://HOST:8443]"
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
    a10|mikrotik|hillstone|none) echo "Fornecedor CGNAT confirmado: $VENDOR" ;;
    *) echo "CGNAT_VENDOR nao definido. Configure o catalogo por fornecedor antes de --dashboards." >&2; exit 1 ;;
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
echo "Backup: $ARCHIVE"

echo "=== ATUALIZAR MAIN SEM REBASE OU RESET ==="
git merge --ff-only "$TARGET"
[[ "$(git rev-parse HEAD)" == "$TARGET" ]] || { echo "SHA incorreto" >&2; exit 1; }

echo "=== MIGRACOES IDPOTENTES ==="
for sql in saved_filters.sql scan_watch.sql udp_watch.sql investigation_cases.sql security_operations.sql; do
  mariadb orbymon < "$BASE/sql/$sql"
done
if [[ "$(mariadb -NBe "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_admin' AND Host='127.0.0.1'")" == 1 ]]; then
  mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
  mariadb -e "GRANT SELECT, INSERT ON orbymon.orby_udp_investigation_notes TO 'orbymon_admin'@'127.0.0.1'"
fi

if [[ "$DASHBOARDS" -eq 1 ]]; then
  echo "=== PUBLICAR GRAFANA (OPCIONAL) ==="
  SOURCE=$(python3 -c "import json;print(json.load(open('/etc/orbymon/bidir.json')).get('source',''))")
  if [[ "$SOURCE" == huawei ]]; then
    TMP_JSON=$(mktemp)
    if [[ -f /etc/grafana/provisioning/datasources/orbyflow-clickhouse.yaml ]]; then
      PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_port_investigation.py" \
        --config /etc/orbymon/bidir.json --output "$TMP_JSON" --clickhouse
    else
      PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" "$BASE/grafana/build_port_investigation.py" \
        --config /etc/orbymon/bidir.json --output "$TMP_JSON"
    fi
    python3 -m json.tool "$TMP_JSON" >/dev/null
    install -o grafana -g grafana -m 0644 "$TMP_JSON" \
      /var/lib/grafana/dashboards/orbymon/orbyflow-portas-scans.json
    rm -f "$TMP_JSON"
  else
    echo "[INFO] Fonte $SOURCE: nao publicar painel exclusivo Huawei."
  fi
  if [[ -n "$ADMIN_URL" ]]; then
    bash "$BASE/scripts/setup-dashboard-catalog.sh" --admin-url "$ADMIN_URL"
  else
    bash "$BASE/scripts/setup-dashboard-catalog.sh"
  fi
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
