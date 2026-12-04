#!/usr/bin/env bash
set -euo pipefail
cd /opt/orbymon
[[ $(id -u) == 0 ]] || { echo "Execute como root"; exit 1; }
[[ -f /etc/orbymon/clickhouse-nat-reader.env ]] || { echo "Banco NAT não configurado"; exit 1; }
echo "=== CONTAS WEB DISPONIVEIS ==="
mariadb -e "SELECT id,username,totp_enabled,disabled FROM orbymon.orby_admin_users ORDER BY id"
read -r -p "IDs autorizados para CGNAT (separados por virgula): " IDS
[[ "$IDS" =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]] || { echo "IDs inválidos"; exit 1; }
N=$(mariadb -N -B -e "SELECT COUNT(*) FROM orbymon.orby_admin_users WHERE id IN ($IDS) AND totp_enabled=1 AND disabled=0")
IFS=, read -ra LIST <<< "$IDS"
[[ "$N" == "${#LIST[@]}" ]] || { echo "IDs inexistentes, repetidos, desativados ou sem 2FA"; exit 1; }
umask 077
TMP=$(mktemp /etc/orbymon/.nat-web.XXXXXX)
trap 'rm -f "$TMP"' EXIT
PASS=$(sed -n 's/^ORBYMON_CH_PASSWORD=//p' /etc/orbymon/clickhouse-nat-reader.env)
[[ "$PASS" =~ ^[0-9a-f]{48}$ ]] || { echo "Credencial inválida"; exit 1; }
printf 'ORBYMON_NAT_ALLOWED_UIDS=%s\nORBYMON_NAT_CH_PASSWORD=%s\n' "$IDS" "$PASS" > "$TMP"
unset PASS
chmod 0600 "$TMP"
mv -f "$TMP" /etc/orbymon/clickhouse-nat-web.env
install -d -m 0755 /etc/systemd/system/orbymon-admin.service.d
printf '[Service]\nEnvironmentFile=/etc/orbymon/clickhouse-nat-web.env\n' > /etc/systemd/system/orbymon-admin.service.d/nat-web.conf
systemctl daemon-reload
systemctl restart orbymon-admin.service
systemctl is-active orbymon-admin.service
echo "Menu Investigação > CGNAT MikroTik (contas autorizadas)."
