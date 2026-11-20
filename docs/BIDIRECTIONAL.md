# OrbyFlow F4 — detecção bidirecional com CGNAT (etapa 1)

Detecta ataques **recebidos** (internet → sua rede) e **originados** (sua rede → internet), separa IP
dedicado de IP de CGNAT e identifica o **IP privado do assinante** (100.64.64.0/19) usando o log NAT do A10.
Somente alertas: nenhuma ação em Huawei, A10, firewall ou BGP.

## Topologia considerada

| Item | Valor |
|---|---|
| Blocos públicos | `187.87.201.0/24` e `45.238.170.0/23` |
| Pools CGNAT (A10) | NAT-POOL-08..11 = `45.238.170.64/26`, `45.238.171.64/26`, `45.238.170.128/26`, `45.238.171.128/26` (32 usuários/IP) |
| Rede privada CGNAT | `100.64.64.0/19` |
| Exportador de fluxos (Huawei) | `187.87.201.193` (classificado como infraestrutura) |
| Servidor OrbyFlow (flow) | `187.87.201.198` (infraestrutura) — assumido; confirme se o digitado foi `87.87.201.198` |
| A10 (origem do syslog) | `10.100.10.10` |

IPs públicos dos blocos que não são pool nem infraestrutura contam como **dedicados**. Ajuste
`extra_infrastructure_cidrs` em `/etc/orbymon/bidir.json` para incluir outros equipamentos próprios.

## Arquitetura

```
A10 --syslog TCP 5514--> orbymon-a10-nat  (framing correto, tabela NAT em memória, log TSV compacto)
                              |  socket Unix /run/orbymon/nat.sock (consulta IP público:porta -> IP privado)
                              |  agregados NÃO amostrados por assinante/minuto -> orby_nat_user_minute
Huawei --NetFlow--> nfcapd --> orbymon-flow-rollup-huawei (a cada 30 s)
                              |  direção in/out, escopo, SYN, portas de serviço, IP privado do assinante
                              v
                        orby_flow_minute --> orbymon-bidir-huawei (a cada 1 min) --> orby_attack_events
                                                                                  \-> orby_alerts
```

## O que foi corrigido em relação à F3

| Problema | Correção |
|---|---|
| Ataque dividido em 2 interfaces nunca somava e não alertava | O detector soma o mesmo alvo entre interfaces; as interfaces ficam no detalhe do evento |
| Só detectava tráfego recebido | Regras `direction: out` (flood, SYN/varredura, ICMP, IP usado como refletor) |
| Reflexão/amplificação não detectável (rollup sem porta de origem) | Rollup guarda porta de origem/destino **de serviço** (<1024 e lista `keep_ports`); regra `IN reflexao/amplificacao UDP` |
| IP de pool CGNAT tratado como dedicado | Limites por escopo: `dedicated`, `cgnat_pool`, `cgnat_private`, `cgnat_subscriber` |
| Sem identificação do assinante | Pool + porta → IP privado pelo log NAT; eventos trazem `top_subscribers` |
| Sem SYN flood | Proporção de fluxos "somente SYN" (`min_syn_ratio`) |
| Syslog A10 truncado em 8096 B / eventos fragmentados | Receptor próprio separa pelo cabeçalho `<PRI>1 timestamp` e só aceita evento com `]` fechado |
| Fluxos com origem forjada (bogon) | Não são descartados; contados em `remoto_nao_publico_mantido` |

## Instalação

Pré-requisitos: fases 1 e 2 e o perfil CGNAT (`setup-cgnat-baseline.sh`).

```bash
cd /opt/orbymon && git pull --ff-only origin main
PYTHONPATH=src python3 -m unittest discover -s tests -q
sudo bash scripts/setup-bidir.sh
```

Para diagnosticar um arquivo de 1 hora já rotacionado (mostra período, eventos/s, liberações casadas e por
que mensagens foram ignoradas, sem IP de assinante):

```bash
sudo -u orbymon env PYTHONPATH=/opt/orbymon/src /opt/orbymon/.venv/bin/python -m fmn_filters.a10_nat \
  --config /opt/orbymon/rules/bidir.example.json \
  --replay-rsyslog /var/log/orbymon/a10/a10-current.ndjson-20261031-20.gz
```

O instalador valida a configuração, cria as tabelas, instala as units e, se existir o spool do rsyslog, roda
`a10_nat --replay-rsyslog` mostrando **somente contagens** — é a prova rápida de que o novo framing recupera
os eventos que o rsyslog fragmentou.

### Ligar o A10 ao receptor (sem mexer no A10)

Em geral o A10 **divide** os logs entre os servidores de um service-group, em vez de copiar para todos;
por isso não se usa uma "segunda destinação". O receptor assume a porta **5514** no lugar do rsyslog:

```bash
sudo bash scripts/a10-receiver-cutover.sh            # troca (backup da conf do rsyslog)
journalctl -u orbymon-a10-nat -f                     # "NAT estado=..." a cada minuto
sudo bash scripts/a10-receiver-cutover.sh --rollback # volta ao rsyslog
```

O A10 reconecta sozinho; há alguns segundos sem log durante a troca. **NTP no A10** antes de trocar
`--time-source received` por `a10`.

### Retenção (arquivos e banco)

| Dado | Onde | Retenção padrão |
|---|---|---|
| Log NAT (TSV por hora, compactado ao fim da hora) | `/var/log/orbymon/a10nat` | 15 dias (`retention.env`) |
| Spool antigo do rsyslog do A10 | `/var/log/orbymon/a10` | 15 dias |
| Arquivos nfcapd | `/var/lib/orbymon/flows/*` | 15 dias |
| Rollup F4 `orby_flow_minute` | MariaDB | 2 dias (`retention_days`) |
| Pares IP da Fase 2 `orby_ip_pairs_minute` | MariaDB | 72 h (`--retention-hours`) |
| Eventos de ataque `orby_attack_events` | MariaDB | sem limite (pequeno) |

Os dias ficam em `/etc/orbymon/retention.env` (editável no [painel](ADMIN.md)). Para enviar à nuvem antes
de apagar, defina em `/etc/orbymon/retention-archive.conf` (somente root, modo 0600)
`ORBYMON_ARCHIVE_CMD=rclone copy {} remoto:orbymon/`; se o envio falhar, o arquivo é mantido.
Com o NetStream completo (~7 Gbps, 1:2048) o rollup recebe dezenas de milhões de linhas por dia: não aumente
`retention_days` sem medir o disco.

### Porta 0 e fragmentos

Tráfego TCP/UDP com porta 0 **não é descartado**: o rollup soma esses pacotes em `zero_port_packets`
(inclui fragmentos não iniciais, que chegam sem cabeçalho L4 — típico de amplificação UDP fragmentada).
As regras `IN porta 0 / fragmentos` e `OUT porta 0 / fragmentos` usam `min_zero_port_ratio`.
No log NAT, mapeamentos com porta 0 (ex. ICMP id 0) também são aceitos.

### Detecção antiga (F3)

Com o NetStream completo, a F3 excede o próprio limite de linhas a cada minuto. Desative-a depois de validar a F4:
`sudo systemctl disable --now orbymon-ddos-huawei.timer`.

### Pontos de observação no Huawei (importante para não duplicar)

Interfaces de borda do NE8000 (VS Bgp) já preenchidas em `rules/bidir.example.json`:

| ifIndex | Interface | Vizinho |
|---|---|---|
| 334 | Vlanif460 | 10.5.50.6, AS 48674 (trânsito, tabela completa) |
| 336 | Vlanif462 | 10.5.50.10, AS 48674 |
| 369 | Vlanif2511 | PTT (187.16.216.x) — ~5 Gbps de entrada |
| 368 | Vlanif2401 | 10.101.101.9, AS 52979 |
| 348 | Vlanif53 | 10.5.50.2, AS 46197 |
| 86 | Vlanif712 | CDN |
| 85 | Vlanif1358 | backup (desligada) |

Os painéis mostram o **nome** da interface a partir da tabela `orby_interface_names` (preenchida pelo
`scripts/sync-huawei-ifnames-snmp.sh` ou manualmente com índices confirmados no `display interface`).
Índice sem nome aparece como "ifIndex N (sem nome)"; índice 0 como "sem interface (0)". A coluna "Captura"
diz onde o Huawei amostrou: "captura na entrada" (inbound) ou "captura na saída" (outbound).

Ao criar uma nova interface de borda, ligue o NetStream nela **e** acrescente o ifIndex nas duas listas;
caso contrário o tráfego dela é descartado pelo filtro.

O mesmo pacote pode ser visto em mais de uma interface (antes e depois do A10). Em `observation_ifindexes`
liste os ifIndex dos **uplinks de internet** (trânsito, CDN, IX) nas duas chaves:

- `in`: o fluxo conta como recebido só se **entrou** por um uplink (`input_if`).
- `out`: o fluxo conta como originado só se **saiu** por um uplink (`output_if`).

O Huawei exporta ifIndex 0 no lado oposto (entrada com `output_if=0`, saída com `input_if=0`), por isso a saída
é filtrada pelo `output_if`. Use o NetStream nos uplinks em `inbound` e `outbound`.

Vazio = sem filtro (aceita tudo; pode haver dupla contagem entre pré e pós-NAT). Se o NetStream do Huawei
enxerga o tráfego **antes** do A10, o IP de origem já é o `100.64.x` (escopo `cgnat_private`) e a identificação
do assinante é direta; se só enxerga depois, a identificação depende do log NAT (`cgnat_subscriber`). Se ambos
existirem, o evento `cgnat_private` prevalece e o `cgnat_subscriber` equivalente é suprimido.

## Regras

Cada regra tem `direction`, `protocols`, filtros opcionais `local_ports`/`remote_ports`, `consecutive_minutes`
(1–5) e `limits` por escopo. Todos os limites informados precisam ser atingidos em **todos** os minutos:

| Limite | Significado |
|---|---|
| `min_pps`, `min_mbps` | taxa do alvo somada entre interfaces |
| `min_remote_ips` | origens distintas (entrada) ou destinos distintos (saída) |
| `min_syn_ratio` | fração dos pacotes vinda de fluxos somente-SYN |

`nat_rules` usam contadores **não amostrados** do A10: alocações de porta por minuto e portas ativas por
assinante (sinal forte de varredura/abuso mesmo com amostragem 1:2048).

**Os limites do exemplo são pontos de partida, não calibrados.** Calibre com tráfego real:

```bash
sudo -u orbymon env $(cat /etc/orbymon/pipeline.env | xargs) python3 -m fmn_filters.attack_report --top-talkers 60
sudo -u orbymon env $(cat /etc/orbymon/pipeline.env | xargs) python3 -m fmn_filters.attack_report --nat-top 60
sudo -u orbymon env $(cat /etc/orbymon/pipeline.env | xargs) python3 -m fmn_filters.bidir_detector --config /etc/orbymon/bidir.json --dry-run
```

## Alertas no Telegram

1. No Telegram, fale com **@BotFather** → `/newbot` → copie o token.
2. Mande uma mensagem ao bot, ou adicione o bot ao grupo da equipe e escreva algo no grupo.
3. No servidor:

```bash
sudo bash scripts/setup-telegram.sh                 # pede o token (sem eco) e lista os chats encontrados
sudo bash scripts/setup-telegram.sh --chat -100XXXX # grava, manda mensagem de teste e ativa o timer
```

Opções: `--min-severity warning|high|critical` (padrão `high`), `--site "POP Salvador"`, `--grafana-url`.
Configuração em `/etc/orbymon/telegram.env` (0640, contém o token). Cada ataque vira um incidente
(regra + sentido + tipo + IP) com três mensagens: **início**, **lembrete** a cada 30 min enquanto continua e
**encerrado** após 20 min sem detecção. Mensagens trazem IP público, pool, assinante CGNAT, protocolo/porta,
pico (bits/s e pps), IPs remotos, interface de entrada/saída e link para o painel F4 filtrado no IP.
Máximo de 15 mensagens por rodada (o excedente vai num resumo e recebe o lembrete depois). Falha de rede
não perde alerta: o evento só é marcado como enviado depois do envio.

## IPv6 e redes internas

- `ipv6_protected_cidrs` (opcional) em `/etc/orbymon/bidir.json`, ex.: `["2804:4fa8::/32"]`: o IPv6 do
  provedor é tratado como IP dedicado nos dois sentidos. O Huawei precisa exportar o NetStream IPv6 para o
  OrbyFlow (`ipv6 netstream export host 187.87.201.198 2056`).
- `extra_infrastructure_cidrs`: redes próprias que conversam com assinantes sem passar pelo A10 (ex.:
  callcenter que acessa CPEs em 100.64.x pela borda). Tráfego entre elas e a rede do provedor é interno e
  não gera alerta.

## Calibração dos limites

Depois de **pelo menos 24 h** de dados no rollup (o rollup guarda 2 dias):

```bash
sudo bash scripts/calibrate.sh            # relatório + proposta; não altera nada
sudo bash scripts/calibrate.sh --apply    # backup de /etc/orbymon/bidir.json e aplica
```

Para cada regra e tipo de IP (dedicado, pool CGNAT, IP privado, assinante) a ferramenta mede, por entidade e
minuto, o mesmo sinal que o detector avalia (pacotes/s e Mbps; SYN/s nas regras de SYN; porta 0/s nas de
porta 0), ignorando minutos com evento de ataque, e propõe `p99,9 × 2` com piso (1000 pps, 10 Mbps).
Cada rodada move um limite no máximo para **metade** ou **4×** do atual (marcado com `*`): a calibração
converge rodando por alguns dias, sem que um dia atípico desregule tudo. Critérios estruturais (IPs remotos,
proporção de SYN e de porta 0) não são alterados. A coluna `alarm/dia` mostra quantos alarmes os limites
atuais teriam gerado no período (teto: não considera o número de IPs remotos).

Um timer diário (`orbymon-calibrate.timer`, 05:17) grava só o relatório e a proposta em
`/var/lib/orbymon/calibration/`; **nunca aplica sozinho**. Para desfazer uma aplicação, copie o `.bak` de volta.

## Consultas (base da etapa 2)

```bash
# Quais IPs (públicos e privados CGNAT) originaram ataque nas últimas 24 h
python3 -m fmn_filters.attack_report --hours 24 --direction out
# Histórico de um assinante (IP privado) ou de um IP público
python3 -m fmn_filters.attack_report --hours 168 --ip 100.64.64.7
```

Tabela `orby_attack_events`: direção, escopo, pool, IP público, IP privado do assinante, protocolo, portas
de serviço, pps, Mbps, IPs remotos, razão SYN, interfaces e detalhes (top remotos, top assinantes).

## Limitações — leia antes de confiar nos números

- **Amostragem NetFlow (1:2048)**: abuso pequeno de um único assinante fica invisível no fluxo; as métricas de
  fluxo são **estimativas**. Verifique contra SNMP se o `nfdump` já multiplicou os contadores
  (`counter_multiplier` = 1.0 assume que sim; não multiplique duas vezes).
- **Latência**: rotação de 30 s + rollup + `settle_minutes` + janelas de minuto = detecção em ~3–5 min. Não
  é detecção em segundos; para isso é preciso um detector em tempo real (ex.: FastNetMon Community) ao lado.
- **Memória do receptor**: cada mapeamento ocupa ~450 bytes. O histórico de mapeamentos fechados fica 15 min
  em memória (`--retention-seconds 900`, ~0,6 GB a ~1500 liberações/s). Rollup atrasado mais que isso deixa
  fluxos sem assinante resolvido.
- **Disco**: depois da troca (`a10-receiver-cutover.sh`) o rsyslog deixa de gravar o log do A10; só o TSV compacto do
  receptor é gravado.
- **Estado NAT em memória**: ao reiniciar, o receptor reconstrói a última janela a partir do log TSV; mapeamentos
  mais antigos ainda abertos (sessões longas) ficam não resolvidos. Fluxos sem mapeamento têm `subscriber_ip`
  vazio e **nunca** são atribuídos por aproximação.
- **Volume do log NAT**: ~2–3 mil eventos/s (log por porta). Avalie *port-batch* no A10 para reduzir.
  O log TSV é compactado por hora e apagado após 15 dias (ver Retenção).
- **IPv6** de assinantes não é classificado (ignorado). Informe se há tráfego IPv6 a proteger.
- Porta de serviço mantida/zerada: portas efêmeras viram 0 no rollup (a resolução NAT usa a porta real antes de zerar).
- Regras `nat_rules` exigem eventos em todos os minutos da janela; assinante parado por um minuto quebra a sequência.
- A camada SQL foi validada por parser MySQL e por testes com cursor simulado, **mas ainda não foi executada
  contra um MariaDB real**; rode primeiro em homologação.
- Não implementado (etapa 2 e seguintes): portal de consulta ao cliente, verificação em listas de reputação
  (blocklists), mitigação (RTBH/FlowSpec), painel Grafana F4.


## Reinício do receptor NAT

Ao iniciar, o receptor relê as últimas `ORBYMON_NAT_RESTORE_HOURS` horas (padrão 2) do log compacto
`/var/log/orbymon/a10nat/nat-events-*.tsv[.gz]` para reconstruir as portas **ativas**. Antes só os últimos 15 min
eram relidos e toda porta alocada antes disso e ainda aberta sumia da tabela: os fluxos dela ficavam sem assinante
até o A10 liberar a porta. A releitura acontece depois de abrir a porta TCP (o A10 espera em vez de ser recusado) e
leva ~1 min a cada 7–8 milhões de eventos. O reset de histórico apaga esses logs; aí a tabela recomeça vazia.

A linha de minuto do journal mostra `consistencia={...}`: `liberacao_sem_alocacao` alto logo após reiniciar é
normal; `realocacao_sem_liberacao` ou `assinante_mudou_de_ip` crescendo depois de horas no ar indicam eventos
`PortFreed` perdidos — nesse caso `ativos` fica maior que o real. Compare `ativos` com o total de portas em uso
do `show cgnv6 nat pool statistics` no A10 no mesmo instante.
