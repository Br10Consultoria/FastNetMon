#!/usr/bin/env bash
# Valida o leitor selecionado sem alterar links, serviços ou arquivos de coleta.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src"
export PYTHONDONTWRITEBYTECODE=1
export ORBYMON_TEST_DB=0
python3 - <<'PY'
from fmn_filters.nfdump_compat import resolve_nfdump, version
reader = resolve_nfdump()
v = version(reader)
print("Leitor:", reader, ".".join(map(str, v)))
if v in ((1, 7, 3), (1, 7, 4)):
    raise SystemExit("Leitor com erro de bytes JSON. Corrija antes de importar.")
if v < (1, 7, 5):
    print("Aviso: leitor legado sem validação de paridade JSON/CSV nesta suíte.")
PY
python3 -m unittest discover -s tests -p test_nfdump_compat.py -v
