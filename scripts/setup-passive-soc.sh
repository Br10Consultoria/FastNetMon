#!/usr/bin/env bash
# Instala unidades sem iniciar coleta, alarmes, Telegram ou mitigação.
set -euo pipefail
BASE="$(cd "$(dirname "$0")/.." && pwd)"
[[ $EUID == 0 && "$BASE" == /opt/orbymon ]] || { echo "Requer instalação oficial e root" >&2; exit 1; }
mode=${1:-}
case "$mode" in
  --install|--filters) archive="" ;;
  --update) archive=${2:?Informe o diretório de backup da atualização} ;;
  *) exit 2 ;;
esac
if [[ "$mode" == --install ]]; then
  for sql in behavior_watch behavior_history; do
    mariadb orbymon < "$BASE/sql/$sql.sql"
  done
  user=$(sed -n 's/^ORBYMON_DB_USER=//p' /etc/orbymon/pipeline.env | tr -d "\"' ")
  [[ "$user" =~ ^[A-Za-z0-9_]+$ ]] || exit 1
  for table in windows findings snapshots chunks long_windows long_findings; do
    mariadb -e "GRANT SELECT,INSERT,UPDATE,DELETE ON orbymon.orby_behavior_$table TO '$user'@'127.0.0.1'"
  done
fi
changed=0
for unit in orbymon-behavior-{watch,long}.{service,timer} orbymon-filter-rules.{service,timer}; do
  if [[ "$mode" == --filters && "$unit" != orbymon-filter-rules.* ]]; then continue; fi
  target="/etc/systemd/system/$unit"
  source="$BASE/deploy/systemd/$unit"
  if [[ -L "$target" ]]; then echo "Link ou máscara preservado: $unit"; continue; fi
  if [[ -f "$target" ]]; then
    cmp -s "$source" "$target" && continue
    # Apenas substituições conhecidas da versão anterior. Preservar alterações locais.
    case "$unit:$(sha256sum "$target" | cut -d' ' -f1)" in
      orbymon-behavior-long.timer:227f5ebeefb2fb2a85d1615a6fb76ad12fd19f6f7f2fec0dab079a8668bf673b|\
      orbymon-filter-rules.service:1c1acdc6d3986675f98e0e265f9293aaff8c5b3719964e0fbe29fd6734cc6364)
        [[ -n "$archive" ]] || archive=$(mktemp -d /root/orbyflow-units-XXXXXXXX)
        cp -p "$target" "$archive/$unit" ;;
      *) echo "[REVISAR] Unidade personalizada preservada: $unit"; continue ;;
    esac
  elif [[ "$mode" == --update ]]; then
    continue
  fi
  install -m 0644 "$source" "$target"
  changed=1
done
if (( changed )); then
  systemctl daemon-reload
  echo "Unidades preparadas. Nenhum timer iniciado."
  if [[ -n "$archive" ]]; then echo "Diretório de backup: $archive"; fi
fi
