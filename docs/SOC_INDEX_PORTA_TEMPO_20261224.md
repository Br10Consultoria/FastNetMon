# Otimizacao controlada da consulta horaria SOC (24/12/2026)

## Evidencia de producao no flow

A observacao horaria TCP de entrada falhou por MariaDB 1969
(max_statement_time) mesmo com fallback 1h -> 6 consultas de 10min.

Ambiente: MariaDB 10.11.14, InnoDB buffer pool 6.50 GiB,
tabela `orbymon.orby_ip_pairs_minute` com aprox. **23,9 milhoes de linhas**,
7,69 GB de dados + 17,06 GB de indices (valores do information_schema;
`table_rows` e estimativa). A particao de dados tem 142 GiB livres.

EXPLAIN da mesma query:
- 1 hora: `PRIMARY` usando apenas `source,bucket_utc`,
  estimativa 1.296.090 linhas.
- 10 minutos: mesma chave, estimativa 205.066 linhas.

Amostras reais com uma lista definida de portas TCP SOC:
- 2026-12-23 18:30 UTC: 8 / 8.006 linhas;
- 2026-12-23 20:30 UTC: 3 / 7.401;
- 2026-12-23 21:30 UTC: 3 / 7.540.

A lista amostrada pode diferir de portas extras cadastradas em
`scan_policy`. As amostras nao medem seletividade de todos os periodos;
um indice novo exige validar o plano real depois de construir.

## Solucao preparada: indice composto opt-in

`ix_pairs_soc_proto_port_time(source,netflow_direction,protocol,dst_port,bucket_utc)`

A consulta ja filtra os quatro primeiros campos por igualdade/IN e
delimita `bucket_utc` em UTC. O indice permite range scans por
servico/direcao/protocolo/intervalo, em vez de varrer quase toda a hora.
Preserva os filtros restantes por ifIndex e `INET6_ATON` e o agrupamento
por par/fatia 10min. Nao altera resultados, assinantes ou semantica NAT.

Para novos bancos, a declaracao entra em `sql/ip_analytics.sql`.
**Bancos existentes NAO recebem esse indice por simples git pull ou
`update-fleet-safe.sh --apply`.** Isso e intencional.

## Instalacao controlada na VM flow

1. Atualizar somente o codigo apos CI verde:

```bash
cd /opt/orbymon
sudo bash scripts/update-fleet-safe.sh --check &&
sudo bash scripts/update-fleet-safe.sh --apply
git log -1 --oneline
```

2. **Somente leitura**: consultar tamanho, espaco livre e existencia de
indices; nao altera banco:

```bash
sudo /opt/orbymon/.venv/bin/python scripts/soc-pairs-index.py --check
```

3. Avaliar janela de baixo trafego/backup e monitorar ingestao/dados de
producao. O script exige reserva conservadora de no minimo 32GiB, ou
2x tamanho atual dados+indices + 8GiB, o que for maior.
Requer root MariaDB via socket local. A operacao online pode consumir
CPU/IO e envolver esperas breves de metadados (MDL). `LOCK=NONE`
solicita DDL com escrita concorrente permitida, nao garante zero
impacto. Validar capacidade de armazenamento, backups e janela.

4. **Somente quando decidido pelo operador**, executar:

```bash
sudo /opt/orbymon/.venv/bin/python scripts/soc-pairs-index.py \
  --apply --confirm-live-ddl
```

DDL gerada:

```sql
ALTER TABLE orby_ip_pairs_minute
 ADD INDEX ix_pairs_soc_proto_port_time
 (source,netflow_direction,protocol,dst_port,bucket_utc),
 ALGORITHM=INPLACE,
 LOCK=NONE;
```

Restrições:
- Não apaga ou substitui nenhum indice; nome existente diferente ou
  indice equivalente resultam em recusa.
- DDL concorrente na tabela resulta em recusa.
- Lock wait configurado apenas na sessão local (`lock_wait_timeout=10`).
- Não altera configuração global do servidor, timers nem o schema de F4.
- Não tenta automaticamente rollback de DDL, rebuild ou restart.
- Se o índice já estiver instalado, repetir não executa ALTER.
- Se MariaDB não suportar a combinação `INPLACE, LOCK=NONE`, a
  operação falha sem trocar silenciosamente para método mais bloqueante.

## Validar melhora real depois da DDL

A) `SHOW INDEX FROM orby_ip_pairs_minute WHERE Key_name='ix_pairs_soc_proto_port_time';`

B) Repetir o mesmo `EXPLAIN FORMAT=JSON` da consulta
`fmn_filters.behavior_watch.query` com filtros reais (configuração local).
Esperado: `key=ix_pairs_soc_proto_port_time`, ou alternativa comprovadamente
eficiente, e estimativa de linhas muito inferior aos 1.296.090 anteriores.
**Não presumir que o otimizador escolherá automaticamente o novo indice.**
Se continuar escolhendo PRIMARY, coletar planos antes de aplicar hints.
Não forçar `FORCE INDEX` no sistema sem comparação de planos e dados.

C) Validar o próximo `orbymon-behavior-watch.service`, resultado do
`--dry-run` e ausência de lacunas, via `journalctl`.

D) Só depois reconstruir manualmente as horas faltantes
`2026-12-23 19:00` e `22:00 UTC`, se os dados fonte ainda existirem,
se nao houver execucao concorrente, e apos preflight de retencao.
Nao inventar historico e nao gravar janela parcial.

## GitHub Actions

`tests/test_soc_pairs_index_optin.py` testa:
- `--check` nao escreve no banco;
- reserva de disco e idempotencia;
- indices equivalentes/conflitantes;
- deteccao de DDL concorrente;
- DDL com `LOCK=NONE` e sem `SET GLOBAL`;
- a query horaria preserva filtros por UTC, protocolos, portas,
  ifIndexes, direcao e par/fatia;
- `update-fleet-safe.sh` nao chama instalador de indice.

**Os testes automatizados nao medem I/O do MariaDB real.**
A validacao do plano e do tempo de consulta continua sendo no flow.
