#!/usr/bin/env bash
# Configuracao inicial SEM fornecedor, IPs reais ou servicos de coleta ativos.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute com sudo" >&2; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"
PY="$BASE/.venv/bin/python"
[[ -x "$PY" ]] || { echo "Venv ausente" >&2; exit 1; }
install -d -o root -g orbymon -m 0750 /etc/orbymon
PROFILE=/etc/orbymon/cgnat-profiles.json
CONFIG=/etc/orbymon/bidir.json
if [[ ! -e "$PROFILE" ]]; then
  install -o root -g orbymon -m 0640 "$BASE/rules/cgnat-profiles.empty.json" "$PROFILE"
  echo "Criado perfil CGNAT vazio: configure blocos e pools pelo painel"
else
  echo "Perfil CGNAT existente preservado"
fi
if [[ ! -e "$CONFIG" ]]; then
  "$PY" - "$BASE/rules/bidir.example.json" "$CONFIG" <<'PY'
import json, pathlib, sys, os
source, destination = map(pathlib.Path, sys.argv[1:])
data = json.loads(source.read_text())
data.update(enabled=False, source="none", provider_name="", asns=[], a10_sources=[],
            ipv6_protected_cidrs=[], extra_infrastructure_cidrs=[],
            observation_ifindexes={"in": [], "out": []})
fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
with os.fdopen(fd, "w") as output:
    json.dump(data, output, ensure_ascii=False, indent=2)
    output.write("\n")
PY
  chown root:orbymon "$CONFIG"
  echo "Criada deteccao DESLIGADA, fonte none, sem IPs/ASNs predefinidos"
else
  echo "Deteccao existente preservada"
fi
"$PY" -m fmn_filters.cgnat_baseline --config "$PROFILE" --validate
"$PY" -m fmn_filters.bidir_detector --config "$CONFIG" --validate
