# OrbyFlow: matriz de evidencias SOC e validacao (23/12/2026)

## Escopo desta etapa: backend, antes dos dashboards

Esta etapa adiciona **tres CLIs read-only** e testes:
- `fmn_filters.soc_evidence_matrix`: correlacao entrada/saida por 24h em
  **quatro blocos completos de seis horas sem sobreposicao**;
- `fmn_filters.soc_history_audit`: diagnostico de janelas sem consolidacao
  e identificacao de possivel reconstrucao em dry-run (SEM alterar dados);
- `fmn_filters.soc_review_evaluation`: avaliacao offline de amostras com
  rotulos humanos, sem inventar falso negativo nem precision global.

Nao cria dashboard, menu ou pagina. Nao altera F4, alarmes, Telegram, timers,
CGNAT, BNG, regras, perfis, usuarios, mitigacao nem casos SOC manuais.
Nao grava novas tabelas. Nenhuma rotina e ativada automaticamente.

## Matriz de evidencias

Identidade de cada fonte observada: direcao, natureza (persistent ou
distributed), protocolo, rede, IP observado. Porta candidata e dimensão
adicional. Quatro **papeis distintos** impedem conclusoes incorretas:

| Sentido | Kind | Papel do IP no achado | Cuidado |
| --- | --- | --- | --- |
| in | distributed | alvo local | origens remotas nao sao o proprio alvo |
| in | persistent | origem externa observada | IP remoto nao e assinante local |
| out | persistent | origem publica observada | IP pode agregar muitos assinantes CGNAT |
| out | distributed | destino externo observado | IP remoto pode ser servico legitimamente popular |

Para cada fonte pre-selecionada analisa snapshots horarios **exatos** com
mesma politica de coleta nas 24h: blocos com achados, portas candidatas,
portas vistas no snapshot, fatias 10min com portas distintas, ocorrencias
de multiplas portas para o mesmo par remoto na mesma fatia, IPs remotos
distintos e horas qualificadas. Nao extrapola fluxos em conexoes.

Correlaciona `orby_scan_windows/findings` (TCP) e
`orby_udp_windows/findings` (UDP) e indica cobertura individual
0..144 janelas em 24h. Na **entrada**, horizontal pode ser atribuido a
um alvo somente quando esse alvo aparece na lista de evidencias
do achado (ou target_key para scan vertical), nunca por src_ip. Listas
truncadas nao provam ausencia. Essas correlacoes derivam do **mesmo
NetStream**; nao sao evidencias independentes de ataque.

Pode cruzar contexto de listas C2 sem identificar clientes por IP publico.
`orby_threat_hits` e `orby_threat_inbound` sao contextuais;
indisponibilidade de schema/permissao e indicada em vez de "zero de
ameacas". C2 e reputacao nao provam malware. Excesso de hits limitados
nao retorna parcial como cobertura completa.

**NAT e atribuicao:** `ScopeMap.classification_origin` do perfil
existente indica explicitamente se o IP e pool CGNAT, infraestrutura,
dedicado declarado, protegido sem funcao confirmada, externo etc.
Mesmo o prefixo dedicado declarado nao prova titularidade; o perfil nao
mapeia usuarios. O snapshot nao tem porta publica de origem; portanto
NAO atribui assinante do A10, MikroTik ou Hillstone. Atribuicao exige
IP publico + protocolo + **porta publica de origem** + horario UTC +
mapeamento vigente verificado no CGNAT, sem presumir que NAT antigo
valeu durante janela historica.

Saidas da matriz sao **classes de prioridade de revisao**, nunca
ataques confirmados, severidade automatica ou elegibilidade Telegram.
Limiar conservador ilustrativo para `REVISAO_PRIORITARIA_ENTRADA`:
entrada distributed, no minimo 2 blocos de 6h, 4 horas qualificadas
em um bloco, 24 pares e 12 fatias. Saida CGNAT recebe
`CGNAT_AGREGADO`, mesmo diante de varredura horizontal,
ate existir identidade privada confiavel.

Falta de snapshot, divergencia de politica ao longo das 24h,
inconsistencia de metadados/limites interrompem a auditoria em vez
de fabricar normalidade.

## CLI na VM flow

Atualizar apenas se o preflight do repositorio e CI passarem:

```bash
cd /opt/orbymon
sudo bash scripts/update-fleet-safe.sh --check &&
sudo bash scripts/update-fleet-safe.sh --apply
git log -1 --oneline
```

Auditoria SOC unificada com inicio/fim exatos UTC (exemplo do periodo
historico ainda presente nos snapshots):

```bash
sudo systemd-run --wait --pipe --collect \
  -p User=orbymon -p Group=orbymon \
  -p WorkingDirectory=/opt/orbymon \
  -p EnvironmentFile=/etc/orbymon/pipeline.env \
  -p Environment=PYTHONPATH=/opt/orbymon/src \
  /opt/orbymon/.venv/bin/python \
  -m fmn_filters.soc_evidence_matrix \
  --utc-end 2026-12-23T11:00:00 \
  --ip 45.238.171.121
```

Remova `--ip` para todas as fontes pre-selecionadas, ou use
`--ip 187.87.201.139` para investigar o alvo TCP/3389.

**Retencao:** o snapshot hourly bruto compacto tem apenas ~72h.
Se o dia do exemplo expirar, **nao force historico**. Para um teste atual,
execute sem `--utc-end`: utiliza a ultima hora consolidada,
mas exige que as quatro janelas independentes e todos os
24 snapshots estejam completos e com politica homogenea.
Se a consolidacao de 6h estiver incompleta, execute a auditoria de
lacunas, nao silencie a falha.

Auditoria de lacunas:

```bash
sudo systemd-run --wait --pipe --collect \
  -p User=orbymon -p Group=orbymon \
  -p WorkingDirectory=/opt/orbymon \
  -p EnvironmentFile=/etc/orbymon/pipeline.env \
  -p Environment=PYTHONPATH=/opt/orbymon/src \
  /opt/orbymon/.venv/bin/python \
  -m fmn_filters.soc_history_audit --hours 24
```

`dry_run_possible` identifica lacuna com snapshots suficientes para
**testar** recuperacao, nao realiza ou autoriza escrita automatica.
Recuperacao continua sendo procedimento assistido, com as verificacoes
previas de cobertura/politica. Nenhum timer automatico novo.

## Medir precisao somente com rotulos verificados

Exporte JSON em uma consulta manual para arquivo na VM, por exemplo:

```bash
# Em uma sessao que ja tenha as variaveis do pipeline corretamente
# fornecidas, o CLI aceita --json. Nao compartilhe credenciais no shell.
python -m fmn_filters.soc_evidence_matrix --json > /tmp/orby-soc-matriz.json
```

Para usar o mesmo isolamento do pipeline, execute via `systemd-run`
e redirecione apenas a saida gerada. O arquivo JSON contem enderecos IP
de evidencias, portanto aplique permissoes adequadas (`umask 077`).

CSV manual (UTF-8) obrigatoriamente com as colunas:

```csv
direction,kind,protocol,network,ip,verdict
in,distributed,tcp,Rede própria,187.87.201.139,inconclusive
out,persistent,tcp,Rede própria,45.238.171.121,inconclusive
```

O campo `verdict` aceita apenas `attack`, `benign` ou
`inconclusive`, apos revisao do operador e de fontes contextuais.
Avaliar offline sem conectar MariaDB:

```bash
PYTHONPATH=src .venv/bin/python -m fmn_filters.soc_review_evaluation \
  --report /tmp/orby-soc-matriz.json --labels /tmp/orby-soc-rotulos.csv
```

O resultado mostra apenas a **proporcao de exemplos rotulados de ataque**
entre candidatos priorizados **que receberam rotulo conclusivo**.
Nao estima precisao global, recall nem taxa de falsos negativos
porque nao inclui o universo de trafego normal e eventos perdidos.
O rotulo `inconclusive` nunca equivale a trafego benigno.

## Planejamento da fase seguinte

Somente **apos** validar os dados reais:
1. Confrontar matriz contra falsos positivos verificados, exemplos de
   ataques reais e amostragem de trafego sem sinal; rever limiares.
2. Adicionar as visualizacoes resultantes aos dashboards/painel ja
   existentes, sem criar menus e sem duplicar paineis.
3. Habilitar notificacao SOC somente com aprovacao explicita da politica,
   deduplicacao forte, atribuicao segura de NAT e testes de precisao.
   Esta etapa nao implementa envio automatico nem o habilita.
