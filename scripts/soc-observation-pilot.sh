#!/usr/bin/env bash
# Preparacao explicita da observacao comportamental: nao liga timers, Telegram ou mitigacao.
set -euo pipefail

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$BASE" == "/opt/orbymon" ]] || {
    echo "Execute na instalacao oficial /opt/orbymon (nao no worktree)." >&2; exit 1;
}
MODE="${1:---check}"
[[ "$#" -le 1 ]] || { echo "Uso: $0 [--check|--install-passive|--dry-run]" >&2; exit 2; }
case "$MODE" in
  --check|--install-passive|--dry-run) ;;
  *) echo "Uso: $0 [--check|--install-passive|--dry-run]" >&2; exit 2 ;;
esac

check() {
  echo "=== TIMERS COMPORTAMENTAIS (nenhum deve ser ativado automaticamente) ==="
  for unit in orbymon-behavior-watch.timer orbymon-behavior-long.timer; do
    printf '%s: enabled=' "$unit"
    systemctl is-enabled "$unit" 2>&1 || true
    printf '%s: active=' "$unit"
    systemctl is-active "$unit" 2>&1 || true
  done
  echo "=== TABELAS COMPORTAMENTAIS ==="
  mariadb orbymon -e "
    SELECT table_name FROM information_schema.tables
    WHERE table_schema='orbymon'
    AND table_name IN ('orby_behavior_windows','orby_behavior_findings',
                       'orby_behavior_snapshots','orby_behavior_chunks',
                       'orby_behavior_long_windows','orby_behavior_long_findings')
    ORDER BY table_name;"
}

[[ -r /etc/orbymon/pipeline.env && -r /etc/orbymon/bidir.json ]] || {
  echo "Pipeline/F4 nao configurados. Nada foi alterado." >&2; exit 1;
}
for cmd in mariadb systemctl; do command -v "$cmd" >/dev/null; done

if [[ "$MODE" == "--install-passive" ]]; then
  [[ "${EUID}" == 0 ]] || { echo "Requer root." >&2; exit 1; }
  for unit in orbymon-behavior-watch.timer orbymon-behavior-long.timer; do
    if systemctl is-active --quiet "$unit"; then
      echo "$unit ja ativo. Recuso alterar instalacao enquanto executa." >&2; exit 1;
    fi
  done
  bash "$BASE/scripts/setup-behavior-watch.sh"
  bash "$BASE/scripts/setup-behavior-history.sh"
  echo "[OK] Tabelas e unidades instaladas; nenhuma agenda ativada."
elif [[ "$MODE" == "--dry-run" ]]; then
  [[ "${EUID}" == 0 ]] || { echo "Requer root." >&2; exit 1; }
  command -v systemd-run >/dev/null
  echo "=== OBSERVACAO DE UMA HORA: somente leitura, sem envio e sem gravacao ==="
  systemd-run --wait --pipe --collect \
    -p User=orbymon -p Group=orbymon -p Nice=10 \
    -p RuntimeMaxSec=180 \
    -p WorkingDirectory=/opt/orbymon \
    -p EnvironmentFile=/etc/orbymon/pipeline.env \
    -p Environment=PYTHONPATH=/opt/orbymon/src \
    /opt/orbymon/.venv/bin/python -m fmn_filters.behavior_watch --dry-run
else
  echo "[CHECK] Nenhuma configuracao, timer, regra ou alerta alterado."
fi
check
