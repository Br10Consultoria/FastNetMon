# Cobertura e armazenamento do piloto Huawei

Instale após a [retenção curta](PILOTO_RETENCAO_CURTA.md). O instalador não
executa apply-reset, não remove dados originais nem muda detectores. Use como
root na raiz da versão conferida, com o ambiente Python da instalação.

```bash
PY=/opt/orbymon/.venv/bin/python
"$PY" -IBu scripts/pilot-capacity-install.py check
"$PY" -IBu scripts/pilot-capacity-install.py apply
sleep 45
"$PY" -IBu scripts/pilot-capacity-install.py verify
```

O monitor usa o socket MariaDB local, lê o ClickHouse com a conta de leitura
e concede ao Grafana consulta às três tabelas auxiliares. O backup de painéis
fica em /root/orbyflow-capacity-v1. A instalação roda a primeira coleta,
confere os arquivos e testa a saúde do Grafana. O provisionamento pode levar
30 segundos. Abra **Cobertura e disco** na Central e confira o período exibido.

## Leitura

- O painel usa horário UTC nas tabelas e o fuso do Grafana nos gráficos. Os
  avisos de detalhe MariaDB mostram o primeiro e último minuto disponíveis
  para Huawei antes de aplicar filtros. Esses limites não provam continuidade.
  O aviso V2 do ClickHouse mostra horas verificadas nos últimos sete dias.
  Tabelas de eventos, alertas e consumo NAT têm cobertura própria.
- O painel de muitos destinos passou a respeitar o intervalo do Grafana. O
  limiar continua em 20 destinos, então uma janela menor pode ocultar casos
  que só atingiriam o limiar em um período maior. O painel por assinante
  explicita a retenção. Ambos dependem do detalhe disponível.
- Nos **resumos** novos o coletor escolhe a fonte por bloco. A cada cinco
  minutos confere cinco minutos recentes, com atraso intencional de cinco a
  dez minutos mais o tempo de processamento. Prefere os cinco minutos
  MariaDB disponíveis e registra divergências. Se faltarem minutos, pode
  usar ClickHouse V2 provisório. Sem fonte completa, deixa lacuna.
- Para cada F2 e F4, a cada rodada tenta também uma hora fechada, aguardando
  4 h e 8 minutos após o fim para cobrir chegadas tardias. Procura as horas
  mais recentes primeiro, até o limite da semana, e repete pendências após
  12 h. A carga inicial pode levar mais de 15 h e depende da disponibilidade
  dos arquivos e manifestos. As horas anteriores à instalação sem cobertura
  comprovada podem permanecer vazias.
- Exige origem Huawei, janela UTC, checkpoints de 30 em 30 segundos no
  fuso America/Sao_Paulo, token, entrega V2 verificada e igualdade de linhas,
  registros, pacotes e bytes por minuto e lote. A paridade recente compara
  os três contadores por minuto com o MariaDB. Não comprova cada atributo
  de IP, assinante ou porta. Nenhum PASS global autoriza uma janela.
- Uma hora confirmada substitui os doze resumos provisórios e grava um
  resumo horário na mesma transação. O Grafana lê os resumos do MariaDB.
  Os intervalos de até 30 dias usam blocos de cinco minutos. Acima disso
  usam horas, mantidas por até 90 dias. Os agregados não permitem recuperar
  IPs. As verificações ficam oito dias e as medições de disco, 30 dias.
  A limpeza em lotes atua só nas três tabelas auxiliares. Nenhum TTL do
  ClickHouse ou prazo de retenção de ocorrências é alterado.
- A proporção de espaço recuperado pelo expurgo não mede compressão. O
  gráfico de alocação mostra dados e índices. A previsão exige leituras
  separadas por 24 horas. A média de SELECT do Grafana requer estatísticas
  de performance_schema já habilitadas. Não há coleta de texto das consultas.
  Os tempos de validação não medem renderização de tela.

## Aceite e reversão

Compare o pico antes dos cortes em pelo menos duas viradas UTC e depois de
uma semana. Verifique ocupação de raiz e dados, folga com reserva de 20%,
atraso de ingestão, estado dos timers e pendências V2. Para 150 GB decimais,
80% correspondem a cerca de 111,76 GiB antes de formatação e demais reservas.
A projeção considera a raiz e o volume compartilhado do piloto.

```bash
journalctl -u orbyflow-capacity-v1.service --no-pager -n 25 -o cat
systemctl list-timers orbyflow-capacity-v1.timer orbyflow-pilot-rolling.timer orbymon-retention.timer
```

Para reverter os dashboards e remover a agenda deste monitor, use
`/opt/orbymon/.venv/bin/python -IBu scripts/pilot-capacity-install.py rollback`.
A reversão preserva as métricas e o acesso de leitura do Grafana e não altera
a retenção curta. Alterações manuais posteriores bloqueiam a substituição dos
painéis. Reprovisionar o catálogo inteiro por outro instalador pode substituir
os avisos desta versão.
