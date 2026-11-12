#!/usr/bin/env bash
# Corrige a leitura JSON de bytes no nfdump 1.7.3/1.7.4 (Ubuntu 24.04).
#
# Bug upstream: https://github.com/phaag/nfdump/commit/b1d2a1f3a885aca4257d73797634cf4a94e50fce
# Nessas versoes, nfdump -o json emite in_bytes=in_packets; nfdump -I nao e afetado.
#
# Instala SOMENTE o binario de leitura nfdump corrigido em /usr/local/bin.
# O coletor /usr/bin/nfcapd permanece intacto e em execucao.
# Uso: sudo bash scripts/setup-nfdump-fixed.sh [--check]
set -Eeuo pipefail
trap 'code=$?; echo "ERRO no setup-nfdump-fixed.sh linha $LINENO (status $code)" >&2' ERR

[[ $EUID -eq 0 ]] || { echo "Execute como root (sudo)"; exit 1; }

MODE=install
case "${1:-}" in
  "") ;;
  --check) MODE=check ;;
  *) echo "Uso: sudo bash scripts/setup-nfdump-fixed.sh [--check]" >&2; exit 2 ;;
esac

nfdump_bin="$(command -v nfdump || true)"
[[ -n "$nfdump_bin" ]] || { echo "nfdump ausente: instale o pacote nfdump"; exit 2; }
version_info=$("$nfdump_bin" -V 2>&1)
version=$(printf '%s\n' "$version_info" | sed -nE 's/.*Version:[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | head -1)
[[ -n "$version" ]] || { echo "Nao foi possivel identificar versao do nfdump: $version_info" >&2; exit 2; }

if [[ ! "$version" =~ ^1\.7\.(3|4)$ ]]; then
  echo "nfdump OK: $version ($nfdump_bin). Nenhuma alteracao."
  exit 0
fi

if [[ "$MODE" == check ]]; then
  echo "INCOMPATIVEL: nfdump $version. JSON in_bytes usa o contador de pacotes." >&2
  echo "Execute sudo bash scripts/setup-nfdump-fixed.sh para corrigir." >&2
  exit 1
fi

echo "nfdump $version possui bug de bytes JSON. Instalando leitor corrigido 1.7.5."
echo "A coleta pelo nfcapd existente NAO sera interrompida."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git build-essential autoconf automake libtool pkg-config \
  flex bison libbz2-dev liblz4-dev libzstd-dev >/dev/null

# Compilar codigo upstream com revisao exata. A tag so pode ser aceita
# quando resolve para o hash previamente revisado e que contem a correcao.
TAG=v1.7.5
EXPECTED_SHA=79d251c89b4075ebea1e6939883e6fe489b7611a
builddir=$(mktemp -d /tmp/orby-nfdump-fixed.XXXXXXXX)
trap 'rm -rf "$builddir"' EXIT
git clone --quiet --depth 1 --branch "$TAG" \
  https://github.com/phaag/nfdump.git "$builddir/source"
actual_sha=$(git -C "$builddir/source" rev-parse HEAD)
[[ "$actual_sha" == "$EXPECTED_SHA" ]] || {
  echo "Hash upstream inesperado ($actual_sha); instalacao cancelada" >&2
  exit 1
}

(
  cd "$builddir/source"
  ./autogen.sh > "$builddir/autogen.log" 2>&1 || {
    cat "$builddir/autogen.log" >&2
    exit 1
  }
  echo "Autogen concluido"; ./configure --prefix=/usr/local --disable-shared > "$builddir/configure.log" 2>&1 || {
    tail -n 100 "$builddir/configure.log" >&2
    exit 1
  }
  echo "Configure concluido"; make -j2 > "$builddir/make.log" 2>&1 || {
    tail -n 100 "$builddir/make.log" >&2
    exit 1
  }
)

# A arvore compilada do autotools pode conter um wrapper libtool (nao
# relocavel). Usar make install com DESTDIR para obter o binario real ELF.
echo "Make concluido. Instalando em staging isolado..."
(
  cd "$builddir/source"
  make install DESTDIR="$builddir/staging" > "$builddir/staging.log" 2>&1 || {
    tail -n 100 "$builddir/staging.log" >&2
    exit 1
  }
)
compiled="$builddir/staging/usr/local/bin/nfdump"
[[ -x "$compiled" ]] || { echo "Binario compilado nao encontrado" >&2; exit 1; }
"$compiled" -V | grep -qE 'Version:[[:space:]]*1\.7\.5' || {
  echo "Compilacao nao produziu nfdump 1.7.5" >&2
  exit 1
}

install -d -m 0755 /usr/local/bin
if [[ -x /usr/local/bin/nfdump ]]; then
  cp -p /usr/local/bin/nfdump "/usr/local/bin/nfdump.bak.$(date +%Y%m%d%H%M%S)"
fi
install -o root -g root -m 0755 "$compiled" /usr/local/bin/nfdump
hash -r
new_version=$(/usr/local/bin/nfdump -V 2>&1)
# Em instalacoes existentes, assegurar que os importadores agendados selecionem
# /usr/local/bin/nfdump sem reinstalar todos os servicos do OrbyFlow.
for unit in orbymon-ip-huawei.service orbymon-ip-mikrotik.service orbymon-flow-rollup-huawei.service; do
  if systemctl cat "$unit" >/dev/null 2>&1; then
    install -d -m 0755 "/etc/systemd/system/$unit.d"
    cat > "/etc/systemd/system/$unit.d/10-orbyflow-nfdump-path.conf" <<'UNIT'
[Service]
Environment=PATH=/usr/local/bin:/usr/bin:/bin
UNIT
  fi
done
systemctl daemon-reload
echo "NOVO LEITOR: $new_version"
echo "Binario em /usr/local/bin/nfdump (coletor /usr/bin/nfcapd preservado)."
echo "IMPORTANTE: os dados de bytes ja gravados no banco nao sao corrigidos automaticamente."
