#!/usr/bin/env bash
# Instalador completo do OrbyFlow num Ubuntu 22.04/24.04 limpo (ou para completar uma instalacao existente).
#
#   cd /opt && sudo git clone https://github.com/Br10Consultoria/FastNetMon.git orbymon
#   cd /opt/orbymon && sudo bash scripts/install.sh --public-host IP_OU_DOMINIO [opcoes]
#
# Opcoes:
#   --public-host H     IP ou dominio do servidor (certificado HTTPS do Grafana). Padrao: primeiro IP da maquina
#   --admin-user NOME   primeiro usuario do painel (padrao admin; senha gerada em /root/orbyflow-painel-acesso.txt)
#   --timezone FUSO     padrao America/Bahia, aplicado uma vez; opcao explicita altera depois
#   --huawei            habilita coletor NetFlow Huawei (UDP/2056) e importador Huawei
#   --wizard            solicita fontes, CGNAT, blocos/ASN/uplinks e ativa pipelines compativeis
#   --no-wizard         nao exibe perguntas de topologia na primeira instalacao
#   --mikrotik          habilita coletor NetFlow MikroTik (UDP/2057)
#   --a10-ip IP         ativa receptor NAT A10 na TCP/5514 aceitando somente esse IP
#   --cgnat-vendor N   a10|mikrotik|hillstone|none para catalogo sem wizard
#   Sem opcoes de integracao: prepara painel, banco, regras e dashboards sem fornecedor
#   --sem-clickhouse    nao instala o ClickHouse (dashboards e detalhe ficam no MariaDB)
#   --sem-grafana       nao instala o Grafana (so painel web e deteccao)
#   --sem-geoip         nao pergunta a licenca MaxMind (ASN/pais)
#   --nao-perguntar     nao faz nenhuma pergunta (pula o que dependeria de resposta)
#
# Pode ser executado de novo: cada etapa preserva senhas, configuracao e dados existentes.
# Nao altera firewall, roteadores, A10 nem BGP. Log completo em /var/log/orbyflow-install.log.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Execute com sudo" >&2; exit 1; }
BASE="$(cd "$(dirname "$0")/.." && pwd)"
LOG=/var/log/orbyflow-install.log
PUBLIC_HOST="" ADMIN_USER=admin A10_IP="" HUAWEI=0 MIKROTIK=0 CLICKHOUSE=1 GRAFANA=1 GEOIP=1 ASK=1
TIMEZONE="America/Bahia" TIMEZONE_EXPLICIT=0
CGNAT_VENDOR=""
WIZARD_FORCE=0 WIZARD_DISABLED=0 WIZARD_RAN=0 EXPLICIT_VENDOR=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-host) PUBLIC_HOST="${2:-}"; shift 2 ;;
    --admin-user) ADMIN_USER="${2:-}"; shift 2 ;;
    --wizard) WIZARD_FORCE=1; shift ;;
    --no-wizard) WIZARD_DISABLED=1; shift ;;
    --timezone) [[ $# -ge 2 ]] || { echo "--timezone exige America/Bahia ou outro fuso valido" >&2; exit 2; }; TIMEZONE="$2"; TIMEZONE_EXPLICIT=1; shift 2 ;;
    --a10-ip) A10_IP="${2:-}"; EXPLICIT_VENDOR=1; shift 2 ;;
    --cgnat-vendor)
      [[ $# -ge 2 ]] || { echo "--cgnat-vendor exige a10|mikrotik|hillstone|none" >&2; exit 2; }
      CGNAT_VENDOR="$2"; EXPLICIT_VENDOR=1; shift 2 ;;
    --huawei) HUAWEI=1; EXPLICIT_VENDOR=1; shift ;;
    --mikrotik) MIKROTIK=1; EXPLICIT_VENDOR=1; shift ;;
    --sem-clickhouse) CLICKHOUSE=0; shift ;;
    --sem-grafana) GRAFANA=0; shift ;;
    --sem-geoip) GEOIP=0; shift ;;
    --nao-perguntar) ASK=0; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "opcao desconhecida: $1 (use --help)" >&2; exit 1 ;;
  esac
done
# Uma instalação geral substituiria arquivos usados pelo observador temporário.
if [[ -e /etc/systemd/system/orbymon-admin.service.d/95-orbyflow-ui.conf ]] ||
   systemctl is-active --quiet orbyflow-soc-observer.service; then
  echo "Piloto ativo. Conclua a observação e reverta as interfaces piloto antes da instalação geral." >&2
  exit 1
fi
[[ -t 0 ]] || ASK=0

# ------------------------------------------------------------------ verificacoes
. /etc/os-release
[[ "$ID" == ubuntu && ( "$VERSION_ID" == 22.04 || "$VERSION_ID" == 24.04 ) ]] || {
  echo "Suportado: Ubuntu 22.04 ou 24.04 (este e $PRETTY_NAME)" >&2; exit 1; }
[[ "$BASE" == /opt/orbymon ]] || { echo "O repositorio precisa estar em /opt/orbymon (os servicos usam esse caminho)" >&2; exit 1; }
[[ -z "$PUBLIC_HOST" ]] && PUBLIC_HOST=$(hostname -I | awk '{print $1}')
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "--public-host invalido" >&2; exit 1; }
[[ "$ADMIN_USER" =~ ^[a-z0-9_.-]{3,40}$ ]] || { echo "--admin-user: 3 a 40 caracteres a-z 0-9 . _ -" >&2; exit 1; }
# Conferir o fuso local instalado, sem permitir caminhos relativos ou arbitrarios.
[[ "$TIMEZONE" =~ ^[A-Za-z0-9_+/-]+$ && -f "/usr/share/zoneinfo/$TIMEZONE" ]] || {
  echo "Fuso desconhecido: $TIMEZONE (confira timedatectl list-timezones)" >&2; exit 2; }
if [[ -n "$CGNAT_VENDOR" ]]; then
  case "$CGNAT_VENDOR" in a10|mikrotik|hillstone|none) ;; *)
    echo "--cgnat-vendor invalido: $CGNAT_VENDOR" >&2; exit 2 ;;
  esac
  if [[ -n "$A10_IP" && "$CGNAT_VENDOR" != a10 ]]; then
    echo "CGNAT informado contradiz --a10-ip; corrija antes da instalacao" >&2
    exit 2
  fi
fi
if [[ -n "$A10_IP" ]]; then
  python3 -c "import ipaddress,sys; ipaddress.ip_address(sys.argv[1])" "$A10_IP" 2>/dev/null || {
    echo "--a10-ip invalido" >&2; exit 1; }
fi
RAM_MB=$(( $(awk '/^MemTotal:/ {print $2}' /proc/meminfo) / 1024 ))
(( RAM_MB >= 3500 )) || { echo "RAM de ${RAM_MB} MB: o minimo e 4 GB (recomendado 16 GB)" >&2; exit 1; }
DISK_GB=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
(( DISK_GB >= 20 )) || { echo "Disco livre de ${DISK_GB} GB: o minimo e 20 GB" >&2; exit 1; }

touch "$LOG"; chmod 0600 "$LOG"
exec > >(tee -a "$LOG") 2>&1
echo; echo "######## OrbyFlow install $(date -Is) host=$PUBLIC_HOST ########"
STEP=""
trap 'rc=$?; if (( rc )); then echo; echo "FALHOU na etapa: $STEP (codigo $rc). Detalhes: $LOG"; echo "Corrija e rode o instalador de novo: as etapas prontas sao preservadas."; fi' EXIT
step() { STEP="$1"; echo; echo "==================== $1 ===================="; }
run() { bash "$BASE/scripts/$1" "${@:2}"; }

# Ao instalar do zero pelo terminal sem escolher um fornecedor por flag,
# perguntar a topologia. Upgrade e execucoes sem TTY permanecem neutros.
if (( WIZARD_FORCE )) || { (( ASK && ! WIZARD_DISABLED && ! EXPLICIT_VENDOR )) && [[ ! -s /etc/orbymon/pipeline.env ]]; }; then
  [[ -t 0 ]] || { echo "O assistente requer terminal interativo. Use --no-wizard ou --huawei/--mikrotik." >&2; exit 2; }
  step "0/14 Assistente de fontes de trafego e CGNAT"
  python3 "$BASE/scripts/install-assistant.py" --collect
  mapfile -t WIZARD_ARGS < <(python3 "$BASE/scripts/install-assistant.py" --install-args)
  (( ${#WIZARD_ARGS[@]} == 3 )) || { echo "Perfil assistido incompleto"; exit 1; }
  HUAWEI="${WIZARD_ARGS[0]}"
  MIKROTIK="${WIZARD_ARGS[1]}"
  A10_IP="${WIZARD_ARGS[2]}"
  WIZARD_RAN=1
fi

# ------------------------------------------------------------------ 1. pacotes
step "1/14 Pacotes do sistema"
export DEBIAN_FRONTEND=noninteractive
# Preserve a configuracao antes de qualquer operacao apt/dpkg.
if (( GEOIP )); then
  python3 "$BASE/scripts/geoip-config.py" preserve || true
fi
# Numa retomada apos falha em 13/14, apt-get update da etapa 1 falharia
# antes de chegar ao ClickHouse; corrigir keyring existente primeiro.
if [[ -f /etc/apt/sources.list.d/clickhouse.list ]]; then
  echo "Verificando assinatura do repositorio ClickHouse existente..."
  bash "$BASE/scripts/repair-clickhouse-apt.sh"
fi
apt-get update -q
apt-get install -y -q python3 python3-venv python3-pip git nfdump tcpdump mariadb-server mariadb-client openssl \
  curl gnupg ca-certificates apt-transport-https acl iputils-ping traceroute dnsutils rsync gzip >/dev/null
# Ubuntu 24.04 distribui nfdump 1.7.3: JSON in_bytes contem in_packets.
# Antes de importar flows, garantir um binario corrigido para novos dados.
run setup-nfdump-fixed.sh
bash "$BASE/scripts/check-nfdump-reader.sh"
systemctl enable --now mariadb >/dev/null

# ------------------------------------------------------------------ 2. usuario, diretorios e coletores
step "2/14 Usuario orbymon, diretorios e coletores NetFlow"
run bootstrap-pilot.sh
# Fuso exibido pelo sistema nao modifica os timestamps UTC do banco. So
# aplicar o padrao na primeira instalacao; em reexecucoes, preservar mudancas
# posteriores feitas pelo administrador com timedatectl set-timezone.
TZ_MARKER=/etc/orbymon/.timezone-initialized
CURRENT_TIMEZONE=$(timedatectl show -p Timezone --value)
# Instalacoes anteriores a esta opcao ja tem pipeline.env, mas nao marcador.
# Nelas, NAO substituir o fuso escolhido manualmente ao fazer upgrade.
if [[ ! -f "$TZ_MARKER" && -s /etc/orbymon/pipeline.env && $TIMEZONE_EXPLICIT -eq 0 ]]; then
  printf '%s\n' "$CURRENT_TIMEZONE" > "$TZ_MARKER"
  chmod 0600 "$TZ_MARKER"
  echo "Fuso existente preservado na atualizacao: $CURRENT_TIMEZONE"
elif [[ ! -f "$TZ_MARKER" ]] || (( TIMEZONE_EXPLICIT )); then
  if [[ "$CURRENT_TIMEZONE" != "$TIMEZONE" ]]; then
    timedatectl set-timezone "$TIMEZONE"
  fi
  printf '%s\n' "$TIMEZONE" > "$TZ_MARKER"
  chmod 0600 "$TZ_MARKER"
  echo "Fuso configurado: $TIMEZONE (antes: $CURRENT_TIMEZONE)"
else
  echo "Fuso local preservado: $CURRENT_TIMEZONE"
fi
if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" != yes ]]; then
  echo "AVISO: NTP ainda nao consta como sincronizado; verifique timedatectl status."
fi
if (( HUAWEI )); then
  systemctl enable --now orbymon-nfcapd@huawei.service
  systemctl is-active orbymon-nfcapd@huawei.service
else
  echo "Huawei: coletor nao iniciado (configure depois se necessario)"
fi
if (( MIKROTIK )); then
  systemctl enable --now orbymon-nfcapd@mikrotik.service
  systemctl is-active orbymon-nfcapd@mikrotik.service
else
  echo "MikroTik: coletor nao iniciado (configure depois se necessario)"
fi

# ------------------------------------------------------------------ 3. python
step "3/14 Ambiente Python (.venv)"
(
  umask 022                                  # bibliotecas legiveis pelos usuarios dos servicos
  [[ -x "$BASE/.venv/bin/python" ]] || python3 -m venv "$BASE/.venv"
  "$BASE/.venv/bin/pip" install -q --upgrade pip
  "$BASE/.venv/bin/pip" install -q -e "$BASE[full]"
  "$BASE/.venv/bin/pip" install -q "flask==3.1.3" "gunicorn==23.0.0" "segno==1.6.6"
)
runuser -u orbymon -- "$BASE/.venv/bin/python" -c "import fmn_filters, pymysql; print('python ok')"

# ------------------------------------------------------------------ 4. banco
step "4/14 Banco MariaDB (orbymon) e usuario do pipeline"
mariadb -e "CREATE DATABASE IF NOT EXISTS orbymon CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
mariadb orbymon < "$BASE/sql/schema.sql"
mariadb orbymon < "$BASE/sql/ddos_passive.sql"
ENV=/etc/orbymon/pipeline.env
DB_PASS=""
[[ -s "$ENV" ]] && DB_PASS=$(sed -n 's/^ORBYMON_DB_PASSWORD=//p' "$ENV" | tr -d "\"' " | head -n 1)
DB_USER=$([[ -s "$ENV" ]] && sed -n 's/^ORBYMON_DB_USER=//p' "$ENV" | tr -d "\"' " | head -n 1 || true)
DB_USER=${DB_USER:-orbymon_writer}
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]] || { echo "ORBYMON_DB_USER invalido em $ENV" >&2; exit 1; }
case "$DB_USER" in root|mysql|orbymon_admin|orbymon_grafana) echo "Exige conta dedicada ao pipeline" >&2; exit 1 ;; esac
if [[ -z "$DB_PASS" ]]; then
  DB_PASS=$(openssl rand -hex 24)
  tmp=$(mktemp /etc/orbymon/.pipeline.XXXXXX)
  printf 'ORBYMON_DB_HOST=127.0.0.1\nORBYMON_DB_PORT=3306\nORBYMON_DB_NAME=orbymon\nORBYMON_DB_USER=%s\nORBYMON_DB_PASSWORD=%s\n' \
    "$DB_USER" "$DB_PASS" > "$tmp"
  chown root:orbymon "$tmp"; chmod 0640 "$tmp"; mv -f "$tmp" "$ENV"
  echo "credenciais do pipeline criadas em $ENV"
fi
[[ "$DB_PASS" =~ ^[A-Za-z0-9_.@%+=-]+$ ]] || { echo "senha do pipeline com caracteres inesperados em $ENV" >&2; exit 1; }
mariadb <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
SQL
python3 "$BASE/scripts/db-access.py" --prepare writer --writer "$DB_USER"
echo "usuario $DB_USER pronto (SELECT/INSERT/UPDATE; DELETE so nas tabelas com retencao, pelas etapas seguintes)"

step "5/14 Ajuste do MariaDB para a RAM (${RAM_MB} MB)"
if [[ -e /etc/mysql/mariadb.conf.d/60-orbymon.cnf ]]; then
  echo "ja ajustado (/etc/mysql/mariadb.conf.d/60-orbymon.cnf): sem reiniciar o MariaDB"
  echo "para recalcular depois de mudar a RAM: sudo bash scripts/tune-mariadb.sh --apply"
else
  run tune-mariadb.sh --apply
fi

# ------------------------------------------------------------------ 6. grafana
if (( GRAFANA )); then
  step "6/14 Grafana (HTTPS na porta 3000)"
  if ! command -v grafana-server >/dev/null && [[ ! -f /etc/apt/sources.list.d/grafana.list ]]; then
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://apt.grafana.com/gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
    echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
  fi
  run setup-grafana.sh --public-host "$PUBLIC_HOST"
else
  step "6/14 Grafana: pulado (--sem-grafana)"
fi

# ------------------------------------------------------------------ 7. fluxos e enriquecimento
step "7/14 Pares de IP, interfaces e GeoIP"
if (( HUAWEI )); then
  run setup-ip-analytics.sh --source huawei
fi
if (( MIKROTIK )); then
  run setup-ip-analytics.sh --source mikrotik
fi
if (( ! HUAWEI && ! MIKROTIK )); then
  run setup-ip-analytics.sh --no-start
fi
run setup-interface-names.sh
if (( GEOIP )); then
  if ! python3 "$BASE/scripts/geoip-config.py" recover; then
    if (( ASK )); then
      echo "GeoLite2 (ASN e pais dos IPs) precisa de conta gratuita MaxMind (maxmind.com > GeoLite2)."
      read -rp "MaxMind AccountID (Enter para pular): " MM_ID
      if [[ "$MM_ID" =~ ^[0-9]+$ ]]; then
        read -rsp "MaxMind LicenseKey (nao aparece na tela): " MM_KEY; echo
        [[ "$MM_KEY" =~ ^[A-Za-z0-9_-]{10,256}$ ]] || { echo "LicenseKey invalida; GeoIP pulado"; MM_ID=""; }
        if [[ -n "$MM_ID" ]]; then
          install -m 0600 /dev/stdin /etc/GeoIP.conf <<CONF
AccountID $MM_ID
LicenseKey $MM_KEY
EditionIDs GeoLite2-ASN GeoLite2-City
CONF
        fi
        unset MM_KEY
      fi
    fi
  fi
  if python3 "$BASE/scripts/geoip-config.py" check; then
    run setup-geoip.sh || echo "AVISO: GeoIP nao configurado agora (confira a licenca e rode scripts/setup-geoip.sh)"
  else
    echo "GeoIP pulado: depois crie /etc/GeoIP.conf e rode sudo bash scripts/setup-geoip.sh"
  fi
fi

# ------------------------------------------------------------------ 8. deteccao
step "8/14 Perfil CGNAT e deteccao bidirecional"
# Sem IPs, ASNs ou pools reais preconfigurados: nunca importar os exemplos do lab.
run setup-neutral-config.sh
# Banco/schema e painel preparados, mas sem receptor A10 nem detector ligado.
run setup-bidir.sh --no-start
if [[ -n "$A10_IP" ]]; then
  install -d -m 0755 /etc/systemd/system/orbymon-a10-nat.service.d
  cat > /etc/systemd/system/orbymon-a10-nat.service.d/10-porta-5514.conf <<UNIT
[Service]
ExecStart=
ExecStart=$BASE/.venv/bin/python -m fmn_filters.a10_nat --config /etc/orbymon/bidir.json --listen 0.0.0.0 --port 5514 --allow $A10_IP --log-dir /var/log/orbymon/a10nat --time-source received
UNIT
  systemctl daemon-reload
  systemctl enable --now orbymon-a10-nat.service
  systemctl restart orbymon-a10-nat.service
  echo "receptor NAT do A10 na TCP/5514, aceitando so $A10_IP"
fi

# ------------------------------------------------------------------ 9. painel
step "9/14 Painel web (HTTPS na porta 8443)"
run setup-admin.sh --user "$ADMIN_USER" --random-password

# ------------------------------------------------------------------ 10. modulos
step "10/14 Backup diario cifrado"
run setup-backup.sh --encrypt

step "11/14 Reputacao, C2/botnets, analise de ataques, alarmes, clientes, linha de base, mitigacao (simulacao) e saude"
run setup-reputation.sh
run setup-threat-intel.sh
run setup-attack-analysis.sh
run setup-filter-rules.sh
run setup-passive-soc.sh --install
run setup-customers.sh
run setup-baseline.sh
run setup-mitigation.sh --prepare
run setup-health.sh
run setup-disk-watch.sh

step "12/14 Desempenho e portas do CGNAT"
run setup-performance.sh --no-start
run setup-cgnat-ports.sh --no-start

# ------------------------------------------------------------------ 13. clickhouse
if (( CLICKHOUSE )); then
  step "13/14 ClickHouse"
  run setup-clickhouse.sh
else
  step "13/14 ClickHouse: pulado (--sem-clickhouse)"
fi

# Schema idempotente para filas F2/F4; nao ativa provedores nem detectores.
run setup-flow-integrity.sh
# Instala o notificador ausente sem ligar alertas nem alterar configuracoes existentes.
run setup-scan-notify.sh --prepare

# Configura topologia antes de processar F4, evitando registrar fluxos sem escopo.
# O detector so e ligado com prefixos reais e ifIndex de observacao informados.
if (( WIZARD_RAN )); then
  step "13b/14 Ativar automaticamente os pipelines suportados"
  "$BASE/.venv/bin/python" "$BASE/scripts/install-assistant.py" --apply
fi

# A publicacao completa ocorre DEPOIS do wizard aplicar blocos, bordas
# e escopo. Assim instalacao nova e --dashboards em servidores antigos
# usam exatamente o mesmo provisionador oficial, sem dados fixos.
if (( GRAFANA )); then
  step "13c/14 Dashboards oficiais atualizados (Grafana)"
  DASH_ARGS=(--admin-url "https://$PUBLIC_HOST:8443")
  if (( WIZARD_RAN )); then
    VENDOR_DASH=$(python3 -c "import json;print(json.load(open('/root/.orbyflow-install-profile.json'))['cgnat_vendor'])")
  elif [[ -n "$CGNAT_VENDOR" ]]; then
    VENDOR_DASH="$CGNAT_VENDOR"
  elif [[ -n "$A10_IP" ]]; then
    VENDOR_DASH=a10
  elif [[ -s /etc/orbymon/dashboard-catalog.env ]]; then
    VENDOR_DASH=$(sed -n 's/^CGNAT_VENDOR=//p' /etc/orbymon/dashboard-catalog.env)
    VENDOR_DASH=${VENDOR_DASH:-unknown}
  elif [[ -s /root/.orbyflow-install-profile.json ]]; then
    VENDOR_DASH=$(python3 -c "import json;print(json.load(open('/root/.orbyflow-install-profile.json')).get('cgnat_vendor','unknown'))")
  else
    VENDOR_DASH=unknown
  fi
  DASH_ARGS+=(--cgnat "$VENDOR_DASH")
  run deploy-live-dashboards.sh "${DASH_ARGS[@]}"
fi

python3 "$BASE/scripts/db-access.py" --prepare all --writer "$DB_USER"

# O ClickHouse reinicia o Grafana na etapa 13. O systemd pode marcar
# "active" antes de a porta 3000 estar pronta, e o processo pode cair depois.
# Nao anunciar instalacao concluida sem confirmar HTTPS local real e estavel.
if (( GRAFANA )); then
  echo "=== Verificando Grafana apos integracao com ClickHouse ==="
  GRAFANA_READY=0
  for _ in {1..180}; do
    if systemctl is-active --quiet grafana-server && \
       curl --noproxy '*' -kfsS --connect-timeout 2 --max-time 2 \
         https://127.0.0.1:3000/api/health >/dev/null 2>&1; then
      GRAFANA_READY=1
      break
    fi
    sleep 1
  done
  if (( GRAFANA_READY )); then
    sleep 5
    if ! systemctl is-active --quiet grafana-server || \
       ! curl --noproxy '*' -kfsS --connect-timeout 2 --max-time 2 \
         https://127.0.0.1:3000/api/health >/dev/null 2>&1; then
      GRAFANA_READY=0
    fi
  fi
  if (( ! GRAFANA_READY )); then
    echo "ERRO: Grafana nao responde em HTTPS localhost:3000 apos ClickHouse." >&2
    echo "Verifique logs do servico e a causa do desligamento (nao apenas context canceled)." >&2
    journalctl -u grafana-server -n 80 --no-pager -l || true
    exit 1
  fi
  echo "[OK] Grafana respondeu via HTTPS/3000 apos o reinicio"
fi

# ------------------------------------------------------------------ 14. verificacao
step "14/14 Verificacao"
UNITS="mariadb orbymon-admin orbymon-health.timer
orbymon-reputation.timer orbymon-backup.timer orbymon-disk-watch.timer"
# A etapa 8 usa setup-bidir.sh --no-start para nao executar o detector
# nem a calibracao antes de configurar a rede. Por isso, nao tratar
# orbymon-calibrate.timer como requisito de instalacao neutra.
(( HUAWEI )) && UNITS="$UNITS orbymon-nfcapd@huawei.service orbymon-ip-huawei.timer"
(( MIKROTIK )) && UNITS="$UNITS orbymon-nfcapd@mikrotik.service orbymon-ip-mikrotik.timer"
[[ -n "$A10_IP" ]] && UNITS="$UNITS orbymon-a10-nat.service"
(( GRAFANA )) && UNITS="$UNITS grafana-server"
(( CLICKHOUSE )) && UNITS="$UNITS clickhouse-server"
FAIL=0
for u in $UNITS; do
  st=$(systemctl is-active "$u" 2>/dev/null || true)
  printf '  %-40s %s\n' "$u" "$st"
  [[ "$st" == active ]] || FAIL=1
done
STEP="verificacao"
IP=$(hostname -I | awk '{print $1}')
cat <<MSG

==================== OrbyFlow instalado ====================
Painel web:  https://$IP:8443   (usuario e senha inicial: sudo cat /root/orbyflow-painel-acesso.txt)
$( (( GRAFANA )) && echo "Grafana:     https://$PUBLIC_HOST:3000  (usuario e senha: sudo cat /root/orbymon-grafana-acesso.txt)")
Certificados autoassinados: o navegador vai pedir confirmacao.

Faltam (pelo painel ou no equipamento):
  1. Painel > Rede/Bordas: conferir blocos, ASN, pools CGNAT e ifIndex de uplinks.
     Sem esses dados o detector permanece desligado (mesmo com o coletor ativo).
  2. NetFlow: Huawei UDP/2056 e MikroTik UDP/2057 conforme selecao; confira
     exportacao real no roteador e regras do firewall (nao alteradas).
  3. CGNAT A10 TCP/5514: confira IP de origem e recebimento real do syslog.
     Log NAT MikroTik/Hillstone ainda exige parser homologado.
  4. Painel > Telegram e E-mail/Webhook: configurar avisos.
  5. Painel > Clientes: ERP; Painel > Mitigacao: BGP apenas em simulacao.
  6. Firewall NAO alterado: liberar portas de coleta apenas dos equipamentos autorizados;
     8443 e 3000/tcp apenas da rede de gerencia.
  7. Guardar fora do servidor a chave dos backups: /etc/orbymon/backup.key
Log da instalacao: $LOG
MSG
if (( HUAWEI )); then
  echo "Huawei: coletor e importador Fase 2 preparados (confirme trafego real no nfdump)."
else
  echo "Huawei: nao selecionado."
fi
if (( MIKROTIK )); then
  echo "MikroTik: coletor e importador Fase 2 preparados (confirme trafego real)."
fi
if (( WIZARD_RAN )); then
  echo "Wizard aplicado: consulte status de F4 no painel; requisitos incompletos ficam pendentes."
else
  echo "Fase 4: ativacao manual apos configurar redes, bordas e revisar os limites."
fi
echo "Guia: docs/INSTALACAO.md (wizard e ativacao de pipelines)."
if (( FAIL )); then
  echo "ATENCAO: algum servico acima nao esta ativo; veja journalctl -u <servico> -n 50"
  exit 1
fi
