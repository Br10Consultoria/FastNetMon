#!/usr/bin/env bash
# Explicit migration of existing server to seven days. No database rebuild or router change.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute como root"; exit 1; }
cd /opt/orbymon
for unit in orbymon-storage-guard.service orbymon-storage-guard.timer orbymon-history-retention.service orbymon-history-retention.timer orbymon-retention.service orbymon-retention.timer orbymon-ip-huawei.service orbymon-ip-mikrotik.service orbymon-flow-rollup-huawei.service; do
    install -m 0644 "deploy/systemd/$unit" /etc/systemd/system/
done
systemctl daemon-reload
systemctl enable --now orbymon-storage-guard.timer
systemctl start orbymon-storage-guard.service
echo "=== Configuracao de sete dias (backup) ==="
PYTHONPATH=src .venv/bin/python - <<'PY'
import json, re, shutil, time
from pathlib import Path
from fmn_filters.bidir_config import validate_config
for name in ("retention.env","bidir.json"):
    p=Path("/etc/orbymon")/name
    if not p.exists(): continue
    p=p.resolve(strict=True)
    backup=p.with_name(p.name+".before-7d-"+str(time.time_ns()))
    shutil.copy2(p,backup)
    backup.chmod(0o600)
    if name=="bidir.json":
        cfg=json.loads(p.read_text())
        cfg["retention_days"]=7
        validate_config(cfg)
        value=json.dumps(cfg,indent=2,ensure_ascii=False)+"\n"
    else:
        value=p.read_text()
        for key in ("ORBYMON_LOG_RETENTION_DAYS","ORBYMON_FLOW_RETENTION_DAYS"):
            value=re.sub(r"(?m)^"+key+r"=.*\n?","",value)
            value+="\n"+key+"='7'\n"
    p.write_text(value)
    print(name+": 7 dias")
PY
install -d -m 0755 /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/90-orbymon-storage.conf <<'EOF'
[Journal]
SystemMaxUse=500M
SystemKeepFree=5G
RuntimeMaxUse=100M
MaxRetentionSec=7day
EOF
systemctl restart systemd-journald
journalctl --rotate
journalctl --vacuum-size=500M
echo "=== TTL ClickHouse (sem materializar/reconstruir) ==="
PYTHONPATH=src .venv/bin/python -m fmn_filters.storage_policy ttl
echo "=== Ativar limpeza automatica ==="
systemctl enable --now orbymon-retention.timer orbymon-history-retention.timer
systemctl start orbymon-retention.service
systemctl start orbymon-history-retention.service
systemctl list-timers --all 'orbymon-*retention*' 'orbymon-storage-guard*' --no-pager
df -h /
echo "Nao reativa coletores suspensos nem mitigacao."
