#!/usr/bin/env bash
# Ativa Telegram de disco independente do MariaDB, sem alterar banco ou NetFlow.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Use sudo"; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"

install -m 0644 "$BASE/deploy/systemd/orbymon-disk-watch.service" /etc/systemd/system/
install -m 0644 "$BASE/deploy/systemd/orbymon-disk-watch.timer" /etc/systemd/system/

# Saude continua exibindo disco no painel, mas o envio Telegram deste item fica
# sob responsabilidade do timer independente, sem duplicar avisos.
install -d -m 0755 /etc/systemd/system/orbymon-health.service.d
cat > /etc/systemd/system/orbymon-health.service.d/20-disk-watch.conf <<'UNIT'
[Service]
Environment=ORBYMON_DISK_ALERTS_EXTERNAL=1
UNIT

systemctl daemon-reload
systemctl enable --now orbymon-disk-watch.timer
systemctl start orbymon-disk-watch.service
systemctl is-active orbymon-disk-watch.timer
echo "Disco: atencao >=85%, critico >=93%. A cada 2min, independe do MariaDB."
echo "Teste sem envio: sudo -u orbymon PYTHONPATH=$BASE/src $BASE/.venv/bin/python -m fmn_filters.disk_watch --check"
echo "Teste Telegram: sudo systemd-run --wait --pipe -p User=orbymon -p Group=orbymon -p RuntimeDirectory=orbymon-disk-watch -p WorkingDirectory=$BASE -p Environment=PYTHONPATH=$BASE/src $BASE/.venv/bin/python -m fmn_filters.disk_watch --test"
echo "Para ver alertas: journalctl -u orbymon-disk-watch.service -n 40 --no-pager"
