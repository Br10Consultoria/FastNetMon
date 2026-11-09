#!/usr/bin/env bash
# Recria a chave local e a origem APT LTS do ClickHouse com verificacao de fingerprint.
# Funciona tanto na primeira instalacao quanto apos NO_PUBKEY em reexecucoes.
# Nao desativa apt-secure e nao confia em chave de outro fornecedor.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute como root/sudo" >&2; exit 1; }
KEY_URL=https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key
KEYRING=/usr/share/keyrings/clickhouse-keyring.gpg
SOURCE=/etc/apt/sources.list.d/clickhouse.list
EXPECTED_FPR=3A9EA1193A97B548BE1457D48919F6BD2B48D754
for bin in curl gpg dpkg awk grep install mktemp chmod mv; do
  command -v "$bin" >/dev/null || { echo "Dependencia ausente: $bin" >&2; exit 1; }
done
install -d -m 0755 /usr/share/keyrings /etc/apt/sources.list.d
TMP_ASC=$(mktemp /tmp/orbyflow-clickhouse-key.XXXXXXXX.asc)
TMP_GPG=$(mktemp /usr/share/keyrings/.clickhouse-keyring.XXXXXXXX.gpg)
trap 'rm -f "$TMP_ASC" "$TMP_GPG"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "$KEY_URL" -o "$TMP_ASC"
gpg --batch --yes --dearmor -o "$TMP_GPG" "$TMP_ASC"
# O ID curto do NO_PUBKEY pode ser de uma subchave. Compare a chave primaria
# completa publicada pelo ClickHouse antes de confiar no novo keyring.
if ! gpg --batch --show-keys --with-colons "$TMP_GPG" 2>/dev/null \
    | awk -F: '$1=="fpr" {print $10}' | grep -Fxq "$EXPECTED_FPR"; then
  echo "ERRO: fingerprint ClickHouse inesperado; keyring anterior preservado" >&2
  exit 1
fi
chmod 0644 "$TMP_GPG"  # _apt deve poder ler o keyring
mv -f "$TMP_GPG" "$KEYRING"
ARCH=$(dpkg --print-architecture)
printf 'deb [signed-by=%s arch=%s] https://packages.clickhouse.com/deb lts main\n' \
  "$KEYRING" "$ARCH" > "$SOURCE"
chmod 0644 "$SOURCE"
echo "OK: ClickHouse LTS configurado com assinatura GPG validada e keyring legivel"
