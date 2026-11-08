#!/usr/bin/env bash
# Bootstrap privado independente do clone: crie a chave no servidor, autorize
# via GitHub Settings > Deploy keys e continue para instalar o OrbyFlow.
# Uso: sudo bash bootstrap-private.sh --public-host IP [--huawei|--mikrotik|--a10-ip IP|...]
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute com sudo/root" >&2; exit 1; }
umask 077
REPO=Br10Consultoria/FastNetMon
REMOTE=git@github.com:${REPO}.git
BASE=/opt/orbymon
KEY=/root/.ssh/orbyflow_deploy_ed25519
SSH_CONF=/root/.ssh/orbyflow-ssh-config
HOST_KEY='github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

echo "=== Preparando cliente SSH/Git ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q git openssh-client ca-certificates >/dev/null
install -d -m 0700 /root/.ssh
if [[ ! -s "$KEY" ]]; then
  [[ ! -e "$KEY" && ! -e "$KEY.pub" ]] || { echo "Chave incompleta em $KEY. Verifique antes de continuar." >&2; exit 1; }
  ssh-keygen -q -t ed25519 -f "$KEY" -N "" -C "orbyflow-$(hostname -s)-deploy"
  echo "[OK] Nova chave ED25519 gerada no proprio servidor"
else
  echo "[OK] Reutilizando chave existente (nunca substituida)"
fi
[[ -s "$KEY.pub" ]] || ssh-keygen -y -f "$KEY" > "$KEY.pub"
chmod 0600 "$KEY"
chmod 0644 "$KEY.pub"
# Host key ED25519 publicada no GitHub Docs (nunca aceite uma chave desconhecida).
KNOWN=/root/.ssh/orbyflow-known-hosts
printf '%s\n' "$HOST_KEY" > "$KNOWN"
chmod 0600 "$KNOWN"
cat > "$SSH_CONF" <<'SSH'
Host github.com
  HostName github.com
  User git
  IdentityFile /root/.ssh/orbyflow_deploy_ed25519
  IdentitiesOnly yes
  StrictHostKeyChecking yes
  UserKnownHostsFile /root/.ssh/orbyflow-known-hosts
  BatchMode yes
SSH
chmod 0600 "$SSH_CONF"
export GIT_SSH_COMMAND="ssh -F $SSH_CONF"

echo
echo "==================================================================="
echo "CADASTRE ESTA CHAVE PUBLICA (a chave privada permanece no servidor):"
echo
cat "$KEY.pub"
echo
echo "GitHub: https://github.com/$REPO/settings/keys"
echo "Settings > Deploy keys > Add deploy key > cole a chave acima."
echo "Titulo sugerido: orbyflow-$(hostname -s)"
echo "Nao selecione Allow write access (somente leitura)."
echo "==================================================================="
echo
until git ls-remote "$REMOTE" HEAD >/dev/null 2>&1; do
  echo "Acesso SSH ainda nao autorizado (ou conectividade SSH indisponivel)."
  [[ -t 0 ]] || { echo "Execute interativamente apos cadastrar a deploy key." >&2; exit 1; }
  read -r -p "Cadastre a chave no GitHub e pressione Enter para testar novamente (Ctrl+C cancela): " _
done
echo "[OK] O servidor agora tem acesso ao repositorio privado"

if [[ -d "$BASE/.git" ]]; then
  echo "[INFO] Clone existente detectado; preservando arquivos locais"
  git -C "$BASE" remote set-url origin "$REMOTE"
  git -C "$BASE" config --local core.sshCommand "ssh -F $SSH_CONF"
  if [[ "$(git -C "$BASE" branch --show-current)" == "main" ]]; then
    git -C "$BASE" pull --ff-only origin main
  else
    echo "[AVISO] Branch atual nao e main: nao alterando codigo do clone existente"
  fi
elif [[ -e "$BASE" ]]; then
  echo "O diretorio $BASE ja existe e nao e um clone git; nao foi modificado" >&2
  exit 1
else
  git clone "$REMOTE" "$BASE"
  git -C "$BASE" config --local core.sshCommand "ssh -F $SSH_CONF"
fi
echo "=== Executando o instalador (sem vendor por padrao) ==="
exec bash "$BASE/scripts/install.sh" "$@"
