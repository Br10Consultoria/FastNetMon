# OrbyFlow: comportamento horaria e MariaDB 1969 (24/12/2026)

## Diagnostico de producao
- Em 2026-12-23 16:08 -03 e 19:08 -03, a coleta horaria
  `orbymon-behavior-watch.service` falhou com
  `pymysql.err.OperationalError (1969, max_statement_time exceeded)`.
- O timer permaneceu ativo; nao era falha de agendamento. A hora UTC
  terminada as 19:00 e 22:00 ficou sem snapshot em
  `orby_behavior_snapshots` e `orby_behavior_windows`.
- O limite original era 25 segundos **por consulta**, entre as quatro
  combinacoes TCP/UDP x in/out. Uma consulta de 1h agregando pares
  sobre redes protegidas pode exceder esse limite em horarios de pico.

## Correcao somente para MariaDB 1969
- Mantem a tentativa inicial de 1h e as mesmas portas/ifIndexes/limites.
- Se apenas esta consulta produzir codigo **1969**, tenta ler a mesma hora
  em seis janelas contiguas de 10min (alinhadas em UTC).
- O `GROUP BY` original ja separa cada fatia de 10min: a particao
  preserva os grupos e as contagens de pares/fatias.
- Total da hora continua limitado a `MAX_ROWS=150000` (sem dados
  parciais); cada subconsulta tem seu proprio `LIMIT` e
  `max_statement_time=25`.
- O resgate tem orcamento adicional de 80 segundos entre subconsultas.
  O service systemd mantem seu timeout global de 150s.
- Qualquer outro erro, uma subconsulta que expire ou estouro de limite
  interrompe a coleta como antes: rollback e ausencia de snapshot para
  o horario. Nunca preenche com zero nem envia notificação.
- Nao cria indice pesado nem altera a configuracao global MariaDB.
- Nao altera politica de deteccao ou versao dos snapshots, nem habilita
  F4, Telegram, mitigacao, BNG, NAT ou timers.

## Testes no proprio GitHub
`tests/test_behavior_timeout_retry.py` verifica:
1. Mesmo conjunto de grupos entre uma consulta horaria bem-sucedida
   e seis consultas de dez minutos depois de um erro 1969.
2. Outro tipo de erro nao aciona o fallback.
3. Subconsulta que falha ou limite total excedido nao retorna parcial.
4. O watcher reverte a transacao e nao insere historico ao falhar.
5. Janela desalinhada nao e repartida.
6. Orcamento de recuperacao limita o tempo adicional.

Os testes do GitHub sao simulados; nao medem a performance do MariaDB
real de producao. Depois de aprovar CI, atualizar via
`scripts/update-fleet-safe.sh --check && ... --apply` e validar a proxima
execucao do timer com `journalctl`.

## Recuperar especificamente os dois snapshots ausentes

Somente apos verificar no banco que `2026-12-23 19:00:00` e
`2026-12-23 22:00:00` UTC continuam ausentes, que os dados
`orby_ip_pairs_minute` ainda existem, e que nao existe execucao
concorrente: invocar o Python do watcher `run(db,cfg,profile,end=...)`
com esses dois fins UTC, **um de cada vez**, e verificar as tabelas antes
da consolidacao 6h/24h. O modulo de producao nao realiza backfill sozinho.

Nao inferir que os dados brutos ainda existam por causa da politica de
retencao de snapshots de 72 horas; sao sistemas de retencao diferentes.
A recuperacao so e segura se as consultas de origem recuperarem o
intervalo completo.

## Verificacao de desempenho real

```bash
sudo journalctl -u orbymon-behavior-watch.service -n 100 --no-pager
mariadb orbymon -e "SELECT bucket_end,row_count,chunk_count FROM orby_behavior_snapshots ORDER BY bucket_end DESC LIMIT 12"
```

Se mesmo as consultas de dez minutos baterem no limite, investigar
`EXPLAIN`, cardinalidade e indices reais de
`orby_ip_pairs_minute`, com diagnostico sem criacao de indice
ou mudanca de servidor em producao.
