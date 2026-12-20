#!/usr/bin/env bash
# Instalacao segura da observacao passiva. Nao executa mitigacao.
# Por padrao apenas audita; --install configura TCP/UDP/paineis/notificador
# opt-in. Correlacao comportamental longa instalada, mas NAO habilitada.
set -euo pipefail
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$BASE" == "/opt/orbymon" ]] || {
    echo "Instale na copia oficial /opt/orbymon, nao no worktree de homologacao." >&2
    exit 1
}
MODE="${1:---check}"
if [[ "$MODE" != "--check" && "$MODE" != "--install" ]]; then
    echo "Uso: sudo bash scripts/setup-attack-observation.sh [--check|--install]" >&2
    exit 2
fi
for cmd in mariadb systemctl; do
    command -v "$cmd" >/dev/null || { echo "Comando ausente: $cmd" >&2; exit 1; }
done
[[ -s /etc/orbymon/bidir.json && -s /etc/orbymon/pipeline.env ]] || {
    echo "Configuracao de rede/pipeline ausente; nao habilitar detectores." >&2
    exit 1
}
if [[ "$MODE" == "--install" ]]; then
    [[ $EUID -eq 0 ]] || { echo "Requer root." >&2; exit 1; }
    # Cada setup e idempotente; preserva dados/limiares ja existentes.
    bash "$BASE/scripts/setup-scan-watch.sh"
    bash "$BASE/scripts/setup-udp-watch.sh"
    bash "$BASE/scripts/setup-port-investigation.sh"
    bash "$BASE/scripts/setup-security-operations.sh"
    # Comportamento 1h e 6/24h: apenas tabelas/unidades (sem timers).
    bash "$BASE/scripts/setup-behavior-watch.sh"
    bash "$BASE/scripts/setup-behavior-history.sh"
    echo "[OK] observacao TCP/UDP instalada; timers comportamentais longos NAO habilitados."
fi
echo "=== TABELAS DE OBSERVACAO ==="
mariadb orbymon -e "
SELECT table_name
FROM information_schema.tables
WHERE table_schema='orbymon' AND table_name IN (
'orby_scan_windows','orby_scan_findings','orby_udp_windows','orby_udp_findings',
'orby_behavior_windows','orby_behavior_findings',
'orby_behavior_long_windows','orby_behavior_long_findings')
ORDER BY table_name"
echo "=== TIMERS (nao altera estados) ==="
systemctl list-timers --all --no-pager 'orbymon-scan-watch*' 'orbymon-udp-watch*' \
    'orbymon-behavior-watch*' 'orbymon-behavior-long*' 'orbymon-scan-notify*' || true
echo "=== DETECTOR TCP/UDP (ultimas janelas) ==="
for pair in "TCP:orby_scan_windows" "UDP:orby_udp_windows"; do
    protocol="${pair%%:*}"
    table="${pair#*:}"
    exists=$(mariadb orbymon -NBe "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='orbymon' AND table_name='$table'")
    if [[ "$exists" == "1" ]]; then
        mariadb orbymon -e "SELECT '$protocol' AS detector, MAX(bucket_end) AS ultima_janela_utc, COUNT(*) AS janelas_24h, SUM(signals) AS sinais_24h FROM $table WHERE bucket_end>=UTC_TIMESTAMP()-INTERVAL 24 HOUR"
    else
        echo "[PENDENTE] $table nao instalada. O Grafana retornara erro 1146 se o painel for publicado."
    fi
done
echo "Observacao passiva: nenhum roteador, RTBH, FlowSpec ou CGNAT modificado."
