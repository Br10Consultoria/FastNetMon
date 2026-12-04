#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]]
cd /opt/orbymon
systemctl is-active --quiet orbymon-nat-ingest.service
if systemctl is-active --quiet orbymon-nat-security.timer || systemctl is-active --quiet orbymon-nat-security.service; then
    echo "Desabilite o timer de segurança antes da migração"; exit 1
fi
PYTHONPATH=src .venv/bin/python - <<'PY'
from fmn_filters import mikrotik_incremental as inc, mikrotik_nat_setup as setup
admin=setup.client(setup.account_env("admin"))
admin.execute(inc.schema(admin.database))
for role in ("writer","reader"):
    c=setup.client(setup.account_env(role))
    c.query("SELECT count() FROM "+inc.TABLE+" WHERE 0")
for name in ("clickhouse-admin.env","clickhouse.env","clickhouse-reader.env"):
    setup.denied(setup.client(setup.read_env(setup.BASE/name)),setup.DB+"."+inc.TABLE)
from fmn_filters.clickhouse import Client
env=setup.read_env(setup.BASE/"grafana-clickhouse.env")
setup.denied(Client("http://127.0.0.1:8123","orbyflow_grafana",env["ORBYFLOW_CH_GRAFANA_PASSWORD"],"orbyflow"),setup.DB+"."+inc.TABLE)
print("Tabela incremental pronta e isolada")
PY
install -o root -g root -m 0644 /dev/null /etc/orbymon/nat-incremental.enabled
systemctl restart orbymon-admin.service
echo "Ativado para novos arquivos; importador não reiniciado. Aguarde cobertura de 20 novos resumos."
