# OrbyFlow — portas públicas observadas por IP privado (Huawei / NETMAP)

## Finalidade e limites

O módulo conta as **portas públicas de origem distintas observadas nos fluxos NetStream
amostrados**, em janelas fechadas de **cinco minutos**, identificando o IP privado
**candidato** via NETMAP válido. Compara a contagem com o tamanho da faixa TCP/UDP
atribuída àquele IP privado, naquela versão de NETMAP.

**Não representa sessões NAT simultaneamente ativas, ocupação real de portas, exaustão
de tabelas nem falha de novas conexões**. Portas podem ser reutilizadas várias vezes na
janela. Para determinar consumo real do CGNAT, integrar contador de sessões NAT do
equipamento (A10/Hillstone/MikroTik). Nunca chamar a métrica de “portas em uso”.

- A coleta é reaproveitada do `orbymon-cgnat-outbound.service` com `cgnat_live`
  (timer de 1 minuto), mas a nova tabela recebe apenas janelas terminadas em
  minutos múltiplos de cinco para controlar crescimento. **Não há segundo leitor
  de nfcapd**, SNMP ou alteração de roteador.
- Apenas faces Huawei com `role=post_nat` e um mapeamento único de IP/porta/protocolo
  durante toda a duração do fluxo.
- O cálculo exige arquivos de janela/margem completos e NETMAP vigente.
- Se exceder 3.500 grupos ou 120.000 chaves de portas, a amostra da janela não
  é publicada (não se usa ranking parcial como se fosse completo).
- Retenção de sete dias em `orbymon_private.orby_cgnat_port_activity`. O Grafana
  acessa somente a view restrita `orbymon.orby_cgnat_port_activity_view`.
- A única ação é registrar métrica e notificar (se ativado). Sem bloqueio, BGP,
  Firewall, Radius, NAT ou mitigação automática.

## Instalação

Atualize a `main` e execute os testes antes de executar os instaladores:

```bash
cd /opt/orbymon
git pull --ff-only origin main
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_cgnat_port_activity.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_cgnat_private.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_botnet_cl_notify.py' -v
```

Com os testes `OK`:

```bash
bash scripts/setup-cgnat-outbound.sh
bash scripts/deploy-live-dashboards.sh
systemctl restart orbymon-admin.service
# O histórico novo só aparece após a próxima janela UTC alinhada em 5 min.
systemctl start orbymon-cgnat-outbound.service
journalctl -u orbymon-cgnat-outbound.service -n 40 --no-pager
mariadb orbymon -e "SELECT COUNT(*) FROM orby_cgnat_port_activity_view;"
```

Painel: **CGNAT - Portas observadas por IP privado (Huawei/NETMAP)**,
separado do dashboard A10 de contagens reais de NAT.

Consulta:
```sql
SELECT bucket_end,private_ip,public_ip,protocol,distinct_ports,allocated_ports,
       observed_pct,flow_records
FROM orby_cgnat_port_activity_view ORDER BY bucket_end DESC,observed_pct DESC
LIMIT 20;
```

## Avisos Telegram (opt-in, desligados por padrão)

**Telegram > Investigação passiva**: marque `Alta diversidade de portas públicas
observadas por IP privado` após comparar a série com o seu baseline.

Valores padrão: pelo menos 300 portas distintas e 80% da faixa NETMAP em uma
janela de cinco minutos. O painel permite ajustar o percentual (70–100%) e o
número mínimo de portas (100–10.000). Nenhum deles mede esgotamento real.

O timer `orbymon-cgnat-notify.timer` existente usa o mesmo bot/chats e envia
no máximo cinco avisos por execução, com intervalo mínimo de 60 min e atividade
nova por IP privado/público/protocolo. O estado de envio é separado, em
`orby_cgnat_port_notify_state`. Nenhum alerta antigo será disparado em massa:
somente última janela com no máximo 12 min de idade.

A integração C2 foi ajustada também para enviar **uma mensagem por IP privado**,
mostrando até seis destinos/famílias, com intervalo mínimo de 60 minutos por chat
e evidência nova. A mudança não modifica o histórico C2 anterior e usa o
marcador `c2-netmap-v2` para diferenciar o novo agrupamento.

## Investigação de destinos por IP privado (somente leitura)

No menu autenticado **Investigação → CGNAT — investigar portas por IP**, informe
o IP privado e clique em **Consultar histórico dos últimos sete dias**.
As consultas são restritas aos operadores com `nat_access`, exigem sessão e
CSRF, não colocam IPs de clientes em URLs e nunca enviam comandos ao BNG ou NAT.

Além da diversidade de portas por IP, as **novas janelas** guardam até seis
pares destino/porta TCP ou UDP para cada IP privado, IP público e protocolo
que tenha pelo menos **20 portas públicas de origem distintas**. O detalhe
contém IP/porta de destino, total de portas de origem públicas distintas
observadas por destino, contagem de fluxos amostrados, bytes/pacotes estimados,
primeira e última observação UTC e total de destinos na janela. Contagens por
destino podem se sobrepor e não devem ser somadas como sessões NAT.

A tabela `orbymon_private.orby_cgnat_port_destinations` possui retenção
de sete dias e não é concedida ao usuário Grafana. O banco só recebe
dados de janelas com cobertura completa e NETMAP unívoco. Se os limites
internos de cardinalidade forem atingidos, detalhes são descartados (sem
apresentar subconjunto como lista completa). O ranking privado de incidentes
permanece limitado, mas o registro de destinos independe de existir sinal
de ataque.

O painel não importa retroativamente os destinos de janelas anteriores ao
deploy. Para uma janela antiga cujos arquivos nfcapd ainda existam, use
`cgnat_live.collect` em `--dry-run` e NETMAP histórico vigente: não regrave
mapeamentos/relatórios históricos como se fossem alertas novos.

**Política de segurança:** nenhuma mitigação, bloqueio, comando para roteador,
BGP, firewall, Radius, alteração de assinatura ou alteração de sessão
PPPoE é executada. A investigação de atividade de portas não equivale
a evidência de infecção ou ataque.

### Reinvestigar uma janela antiga sem gravar nem bloquear

Se o arquivo nfcapd da janela ainda existir e estiver dentro das últimas 48
horas, é possível consultar os destinos de um único IP privado/candidato
sem criar registros no banco nem acionar Telegram:

```bash
cd /opt/orbymon
PYTHONPATH=src .venv/bin/python -m fmn_filters.cgnat_port_activity \
  --private 100.80.6.113 \
  --public 201.130.30.241 \
  --end 2026-12-18T14:50:00Z
```

A consulta exige IP privado, IP público post-NAT e fim UTC alinhado em cinco
minutos; lê somente o snapshot NETMAP histórico e os fluxos existentes.
Mostra até seis destinos/portas por origem e protocolo (mínimo 20 portas de
origem distintas). Também informa até oito portas de origem públicas
amostradas para validação de tuplas, contagens de fluxos, volume estimado,
horários e versão NETMAP. Se os arquivos estiverem incompletos, o comando
não apresenta uma atribuição como se fosse verificada.

Não há backfill automático no MariaDB para janelas anteriores à instalação
do recurso de detalhes; a linha do histórico agregado de portas permanece.

### Flags TCP nos destinos (monitoramento, sem acao automatica)

Cada destino TCP observado nas novas janelas passa a registrar uma lista
limitada de combinacoes de flags, com **numero de registros de fluxo**
por combinacao (ex.: `A:518,AP:2`). Não é contagem de pacotes por flag nem
prova de handshake ou sessão estabelecida. Registros sem flags válidas
são indicados por `-`; destinos UDP não possuem flags TCP.

No painel autenticado **Investigação → CGNAT — investigar portas por IP**,
a coluna **Flags TCP (fluxos)** apresenta o resumo. A consulta histórica
pontual `python -m fmn_filters.cgnat_port_activity --private ... --public ...
--end ...` também imprime `FLAGS_TCP_FLUXOS`. O histórico já gravado
antes dessa versão não recebe flags retroativamente; as novas amostras são
persistidas após aplicar `scripts/setup-cgnat-outbound.sh`.

As flags A (ACK) e AP (ACK+PSH) em fluxos agregados não comprovam varredura,
infecção, ataque nem impossibilidade de conexão. NetStream pós-NAT pode
ser amostrado e unilateral, omitindo o handshake de outras direções. **Não
criar bloqueios nem alarmes de ataque com base apenas nesse indicador.**

### Painel de comparação comportamental passiva (24 horas)

Em **Investigação → CGNAT — comportamento 24h** (`/cgnat-linha-base`),
a página autenticada com autorização NAT consulta três perspectivas:

1. Cobertura da fonte de portas (`orby_cgnat_port_activity_view`):
   janelas distintas, primeiro e último horário e IPs privados com algum
   mapeamento candidato NETMAP.
2. Top 40 por diversidade máxima, usando **todos os registros de
   diversidade de portas**, agrupados por IP privado, IP público, protocolo
   e tamanho da faixa. Mostra janelas observadas, média e máximo de portas
   distintas e percentual, além de quantas janelas ultrapassaram 20%.
   **20% é marcador descritivo, não um limite de alarme**.
3. Top 40 pares privados/destino/porta com pelo menos 3 janelas na tabela
   restrita de destinos; o conjunto de origem **não inclui todo o tráfego**:
   apenas origens com 20 ou mais portas distintas, e no máximo seis destinos
   por origem e janela.

A comparação será rotulada como **amostra insuficiente** até o histórico
apresentar pelo menos 23 horas de extensão temporal e 200 das 288 janelas
possíveis de cinco minutos. Mesmo depois disso, ainda será uma comparação
amostral do fluxo observado, sem prova de segurança, infestação, sessões
NAT simultâneas, erros CGNAT ou abuso. IPs de assinantes continuam no painel
restrito; o formulário de investigação de IP utiliza POST e não coloca o IP
privado no URL de busca.

Não existem novas tabelas, triggers, cron jobs, notificações ou
classificadores de ataque neste painel. São exclusivamente três consultas
SELECT com tempo de execução limitado. A atualização da aplicação exige
apenas reiniciar `orbymon-admin.service` após os testes. A presença de
conexões recorrentes em portas TCP pouco usuais não prova malícia; eventual
investigação deve cruzar horários, flags, NETMAP e logs PPPoE/NAT.
