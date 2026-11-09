# Fontes de ameaças e correlação com NetFlow/IPFIX — OrbyFlow

## Capacidades existentes

**Painel > Investigação > C2 e botnets** recebe listas de IPs suspeitos e as
correlaciona passivamente com o tráfego de rede já agregado (MariaDB ou
ClickHouse). A execução ocorre pelo `orbymon-threat-intel.timer` a cada 10
minutos; o download dos feeds respeita `ORBYMON_THREAT_REFRESH_H` (padrão 6 h).

- **Saída (OUT):** cliente ou IP local conversou com IP externo listado.
  Quando existe log NAT suficiente, o OrbyFlow usa o campo subscriber_ip já
  correlacionado pelo pipeline. Sem log NAT, não atribui autor individual a
  usuário de CGNAT.
- **Entrada (IN):** IP externo listado foi observado enviando tráfego para
  IP protegido. Salvo separadamente em `orby_threat_inbound`. **Não
  confirma DDoS, infecção nem ataque** e não toma medida de bloqueio.
- **Sem NetFlow/IPFIX:** fontes podem ser baixadas e atualizadas, mas os
  resultados de conexões permanecem vazios. A coleta não é ativada por esta
  implementação nem requer um fabricante específico.
- Fluxos são amostrados. Ausência de evidência não significa ausência de
  conexões, e indicadores têm falsos positivos.

## Fontes

- **Feodo Tracker** (abuse.ch): botnets/C2 por IP (já existente).
- **ThreatFox** (abuse.ch): IOC de C2 por IP:porta (já existente, precisa de Auth-Key).
- **C2IntelFeeds**: endereços C2 e descrições (já existente).
- **Spamhaus DROP**: redes de alta preocupação em lista pública; já
  existente. DROP **não equivale** à DNSBL ZEN para e-mail.
- **IPsum / Emerging Threats / CyberCrime**: feeds externos já existentes.
- **IPThreat 100** (NOVO): lista pública textual indicada pelo operador
  `https://lists.ipthreat.net/file/ipthreat-lists/threat/threat-100.txt`.
  Se o conteúdo mudar de formato, a coleta marca falha e mantém a última
  cópia válida.
- **URLhaus (NOVO):** `https://urlhaus-api.abuse.ch/v1/urls/recent/`,
  autenticado pelo cabeçalho `Auth-Key`. A consulta cobre no máximo 1000
  URLs recentes (últimos 3 dias); extraímos apenas `host` que seja um
  **IP literal público** e que tenha `url_status=online`. Não resolvemos
  domínios de malware para IP, para evitar acusar IP de infraestrutura
  compartilhada. Isso não é cobertura completa do URLhaus.

Acesso à API URLhaus depende dos termos comerciais da abuse.ch:
https://urlhaus.abuse.ch/api/

O painel **C2 e botnets** permite ativar/desativar cada fonte, configurar a
Auth-Key URLhaus (nunca gravada em Git), configurar o intervalo e habilitar,
com consciência, os alertas de reputação para tráfego de saída. A observação
de entrada **não gera alertas automáticos**.

## Spamhaus: não confundir tokens

A consulta de reputação de IPs próprios fica em **Painel > Reputação**.
Ali existem duas credenciais de protocolos diferentes:

1. `SPAMHAUS_DQS_KEY` — 26 caracteres, DNS
   `<chave>.zen.dq.spamhaus.net`. Uso comercial exige direito de acesso.
2. `SPAMHAUS_HTTPS_KEY` — token Bearer completo da **API HTTPS oficial**
   `https://apibl.spamhaus.net/lookup/v1/ZEN/<IP>`. Salvo apenas no
   `reputation.env` protegido. A página oferece **consulta pontual de
   um IP**: não percorre automaticamente os 4096 IPs de um /20, para não
   exceder quotas contratadas sem autorização do operador.

O resultado 200 contém `resp` com códigos SBL/XBL/PBL; HTTP 404 significa
não listado. Os códigos PBL 1010/1011 são tratados como informação de
política SMTP, não como prova de abuso. 401/403: consultar licença/chave;
429: cota atingida.

Docs oficiais:
- https://docs.spamhaus.com/datasets/docs/source/70-access-methods/web-query-service/020-api-auth.html
- https://docs.spamhaus.com/datasets/docs/source/70-access-methods/web-query-service/040-api-queries.html

**Nunca enviar o token completo em chat, issue, PR, log, URL ou teste.**

## Instalar atualização em servidor existente

```bash
cd /opt/orbymon
git pull --ff-only origin main

# Aplica tabela de entrada, grants restritos e mantém credenciais existentes
sudo bash scripts/setup-threat-intel.sh

# Atualiza o painel para exibir as novas seções
sudo systemctl restart orbymon-admin

# Conferir timers, logs e tabelas
systemctl list-timers orbymon-threat-intel.timer
journalctl -u orbymon-threat-intel.service -n 80 --no-pager
mariadb orbymon -e "SELECT name,status,entries,last_ok,error FROM orby_threat_sources ORDER BY name"
mariadb orbymon -e "SELECT target_ip,remote_ip,sources,last_seen FROM orby_threat_inbound ORDER BY last_seen DESC LIMIT 20"
```

Para a atualização das listas sem rodar uma consulta repetida de quota,
use o timer agendado; o setup já executa uma primeira coleta.

## Fontes de apoio não incorporadas automaticamente

- `https://botnet.cl/attacks?family=all` expõe **alvos** reportados de
  ataques, não necessariamente IPs das origens atacantes. Não usar como
  blacklist de emissores.
- Shadowserver Network Reporting, SANS DShield, GreyNoise Community,
  AlienVault OTX e Cisco Talos podem enriquecer investigações, sujeito
  a autenticação, licença, limites e formato de cada fonte.
