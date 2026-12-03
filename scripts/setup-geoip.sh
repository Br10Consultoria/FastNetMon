#!/usr/bin/env bash
# Install OrbyFlow GeoLite2 integration without reading secrets into shell history.
set -euo pipefail
umask 027
[[ $EUID -eq 0 ]] || { echo "Execute com sudo" >&2; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"
GEOIP_DIR=/var/lib/orbymon/geoip
ENV_FILE=/etc/orbymon/ip-analytics.env
[[ -x "$BASE/.venv/bin/python" ]] || { echo "Venv .venv ausente" >&2; exit 1; }
id orbymon >/dev/null || { echo "Usuario orbymon ausente" >&2; exit 1; }
python3 "$BASE/scripts/geoip-config.py" preserve || true
if ! command -v geoipupdate >/dev/null; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confold install -y geoipupdate
fi
python3 "$BASE/scripts/geoip-config.py" recover || true
if [[ ! -s /etc/GeoIP.conf ]] ||
   ! grep -Eq '^[[:space:]]*AccountID[[:space:]]+[0-9]+' /etc/GeoIP.conf ||
   ! grep -Eq '^[[:space:]]*LicenseKey[[:space:]]+[^[:space:]#]+' /etc/GeoIP.conf ||
   ! grep -E '^[[:space:]]*EditionIDs[[:space:]]+' /etc/GeoIP.conf | grep -q 'GeoLite2-ASN' ||
   ! grep -E '^[[:space:]]*EditionIDs[[:space:]]+' /etc/GeoIP.conf | grep -q 'GeoLite2-City' ||
   grep -Eq '^[[:space:]]*(AccountID|LicenseKey)[[:space:]]+(YOUR_|SUA_|SEU_)' /etc/GeoIP.conf; then
  echo "Configure /etc/GeoIP.conf: AccountID, LicenseKey e EditionIDs GeoLite2-ASN GeoLite2-City" >&2
  echo "Nao compartilhe chave nem coloque-a no GitHub/chat." >&2
  exit 2
fi
chown root:root /etc/GeoIP.conf
chmod 0600 /etc/GeoIP.conf
python3 "$BASE/scripts/geoip-config.py" preserve
install -d -m 0750 -o root -g orbymon "$GEOIP_DIR"
bash "$BASE/scripts/update-geoip.sh"
# Pacotes do venv precisam ser importaveis pelo usuario orbymon.
# O umask 027 usado para configs sigilosas nao deve ser usado para pip:
# isso pode criar bibliotecas root:root inacessiveis ao usuario do servico.
(
  umask 022
  "$BASE/.venv/bin/python" -m pip install -e "$BASE[geo]"
)
if ! runuser -u orbymon -- "$BASE/.venv/bin/python" -c 'import geoip2.database; import fmn_filters.enrichment'; then
  echo "Python nao importavel como orbymon; execute sudo bash scripts/repair-geoip-python.sh" >&2
  exit 1
fi
# Prova de leitura das duas bases pelo usuario real antes de ativar a configuracao.
runuser -u orbymon -- env PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" - "$GEOIP_DIR" <<'PY'
import sys
from pathlib import Path
from fmn_filters.enrichment import Enricher
root=Path(sys.argv[1])
e=Enricher(str(root/"GeoLite2-ASN.mmdb"),str(root/"GeoLite2-City.mmdb"))
try:
    a=e.lookup("8.8.8.8")
    b=e.lookup("2001:4860:4860::8888")
    if not all(x.get("asn") and x.get("asn_name") and x.get("country") and
               x.get("latitude") is not None and x.get("longitude") is not None for x in (a,b)):
        raise SystemExit("GeoLite2: teste IPv4/IPv6 incompleto")
    print("GeoLite2: leitura e enriquecimento IPv4/IPv6 OK")
finally:
    e.close()
PY
# so cria se faltar: reaplicar 0750 tira o "x" que o Grafana usa para ler o certificado TLS
[[ -d /etc/orbymon ]] || install -d -m 0750 -o root -g orbymon /etc/orbymon
TMP="$(mktemp /etc/orbymon/.geoip-XXXXXXXX)"
trap 'rm -f "$TMP"' EXIT
if [[ -f "$ENV_FILE" ]]; then
  grep -vE '^ORBYMON_(ASN|CITY)_MMDB=' "$ENV_FILE" > "$TMP" || true
  cp -p "$ENV_FILE" "$ENV_FILE.bak.$(date -u +%Y%m%dT%H%M%SZ)"
fi
printf 'ORBYMON_ASN_MMDB=%s/GeoLite2-ASN.mmdb\n' "$GEOIP_DIR" >> "$TMP"
printf 'ORBYMON_CITY_MMDB=%s/GeoLite2-City.mmdb\n' "$GEOIP_DIR" >> "$TMP"
install -m 0640 -o root -g orbymon "$TMP" "$ENV_FILE"
install -m 0644 "$BASE/deploy/systemd/orbymon-geoip-update.service" /etc/systemd/system/
install -m 0644 "$BASE/deploy/systemd/orbymon-geoip-update.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now orbymon-geoip-update.timer
echo "GeoLite2 configurada; apenas novos flows elegiveis receberao ASN/geo."
echo "Nao reimporte arquivos previamente contabilizados."
ls -lh "$GEOIP_DIR"/GeoLite2-{ASN,City}.mmdb
