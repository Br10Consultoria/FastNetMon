#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
cd /opt/orbymon
systemctl is-active --quiet orbymon-nat-ingest.service
id orbymon-admin >/dev/null
install -d -o root -g orbymon-admin -m 2750 /var/lib/orbymon/nat-security
if [[ ! -e /etc/orbymon/nat-security.json ]]; then
    PYTHONPATH=src .venv/bin/python -c 'import json; from fmn_filters.mikrotik_security import DEFAULT; print(json.dumps(DEFAULT,indent=2))' | install -o root -g root -m 0644 /dev/stdin /etc/orbymon/nat-security.json
fi
install -m 0644 deploy/systemd/orbymon-nat-security.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl restart orbymon-admin.service
echo "Instalado sem habilitar timer. Valide dry-run e primeira janela."
