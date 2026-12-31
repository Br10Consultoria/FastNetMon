#!/bin/bash
# Somente diagnóstico. Execute a partir do clone conferido.
set -euo pipefail
cd "$(dirname "$0")"
PY=/opt/orbymon/.venv/bin/python
SOC=orbyflow-soc-observer.service
check_soc() {
    systemctl is-active --quiet "$SOC" &&
        test "$before" = "$(systemctl show "$SOC" -p InvocationID --value)"
}
before=$(systemctl show "$SOC" -p InvocationID --value)
test -n "$before"
check_soc
finish() {
    local rc=$?
    trap - EXIT
    if ! check_soc; then
        echo "ATENÇÃO observador inativo ou execução alterada"
        exit 4
    fi
    echo "Mesma execução SOC ativa. Código do diagnóstico de armazenamento $rc"
    exit "$rc"
}
trap finish EXIT
echo "=== Capacidade, dependências e retenção ==="
timeout 100s ionice -c3 nice -n 15 "$PY" -IB pilot-storage-review.py
check_soc
echo "=== Auditoria SOC ==="
rc=0
timeout 45s python3 -IB pilot-observation-report.py || rc=$?
echo "Código SOC $rc"
if [[ "$rc" != 0 && "$rc" != 2 ]]; then exit "$rc"; fi
if [[ "${1:-}" == "--compare" ]]; then
    check_soc
    timeout 10s "$PY" -IB pilot-storage-review.py --disk-only
    echo "=== Paridade Huawei F2 e F4 em três minutos fechados ==="
    timeout 150s ionice -c3 nice -n 15 "$PY" -IB pilot-storage-parity.py
fi
