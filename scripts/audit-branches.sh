#!/usr/bin/env bash
# Relatorio somente leitura. Nenhuma branch criada, apagada, resetada ou mesclada.
set -euo pipefail
BASE=/opt/orbymon
[[ -d "$BASE/.git" || -f "$BASE/.git" ]] || {
  echo "Checkout Git ausente em $BASE" >&2; exit 1;
}
cd "$BASE"
git show-ref --verify --quiet refs/remotes/origin/main || {
  echo "Execute 'git fetch origin' antes de auditar" >&2; exit 1;
}
MAIN=refs/remotes/origin/main
TOTAL=0
MERGED=0
DIVERGED=0
echo "BRANCH | MAIN_ONLY | BRANCH_ONLY | ESTADO"
while IFS= read -r branch; do
  [[ -n "$branch" && "$branch" != HEAD && "$branch" != main ]] || continue
  ref="refs/remotes/origin/$branch"
  read -r behind ahead < <(git rev-list --left-right --count "$MAIN...$ref")
  status=divergente
  if [[ "$ahead" == 0 ]]; then
    status=incorporada_na_main
    MERGED=$((MERGED+1))
  else
    DIVERGED=$((DIVERGED+1))
  fi
  printf '%s | %s | %s | %s\n' "$branch" "$behind" "$ahead" "$status"
  TOTAL=$((TOTAL+1))
done < <(git for-each-ref --format='%(refname:strip=3)' refs/remotes/origin)
echo "=== RESUMO (refs locais origin) ==="
echo "Total secundarias: $TOTAL"
echo "Incorporadas: $MERGED"
echo "Com commits exclusivos: $DIVERGED"
echo "Nao use reset --hard, push --force ou merge de todas indiscriminadamente."
echo "Servidor de producao deve seguir main; branches antigas sao historico/revisao."
