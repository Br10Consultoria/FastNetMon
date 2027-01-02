# Retenção curta no piloto Huawei

Use apenas no servidor de homologação descartável. A meta de 150 GB precisa
ser medida com os demais consumidores do disco e a reserva da proteção.
A política limita dias de histórico, sem impor uma cota em bytes.

O instalador scripts/pilot-rolling-apply.sh apply-reset aguarda a conclusão da
liberação v4 de 29/12. Exige a mensagem de remoção no journal e ausência da
tabela de reserva. O modo check de scripts/pilot-rolling.py faz a prévia de
esquema e datas sem mudar dados. As sondagens F2 e F4 rejeitam origens
adicionais. O agregado de tráfego é global e não distingue origens.

## Perdas autorizadas para este piloto

- F2 (orby_ip_pairs_minute) perde as partições anteriores a ontem UTC.
- F4 (orby_flow_minute) e tráfego (orby_traffic_minute) perdem todas as
  linhas na primeira troca das tabelas sem partições, inclusive as recentes.
  O instalador copia a estrutura para tabelas vazias, valida colunas e índices,
  troca os nomes juntos e exclui os originais. Reaplicar preserva as tabelas
  já particionadas. O DDL faz commits implícitos e a operação não tem desfazer.
- Os novos lotes F4 e tráfego usam InnoDB COMPRESSED com páginas de 8 KiB.
  Pode haver aumento de CPU. O instalador encerra o piloto temporário de
  tráfego, pausando só o timer desse importador durante a reversão do módulo.
  Os lotes já empacotados continuam separados. Os checkpoints permanecem.
  Consultas históricas, detectores e alertas dependentes das janelas recentes
  podem ficar incompletos até a recomposição. Uma troca pode esperar locks.
- A retenção existente de logs NAT e spool rotacionado do A10 passa para dois
  dias, mantendo um dia se já configurado. Vale na próxima execução da retenção
  e respeita o arquivamento configurado. Não muda arquivos nfcapd, ClickHouse,
  tabelas NAT, eventos, regras, credenciais ou o observador.

## Operação

orbyflow-pilot-rolling.timer executa a cada hora no minuto 16 UTC, inclusive
após reinício. A rotação estende p_future e remove partições vencidas das
três tabelas. Em condições normais ficam hoje e ontem UTC, com atraso de até
uma rodada. Registros atrasados anteriores à primeira partição entram nela
até a próxima expiração. Os demais dados continuam com as políticas anteriores.

Após instalar, conferir imediatamente e repetir após duas viradas UTC e após
um ciclo completo das demais retenções. Medir também no pico, antes do corte.
Comparar o espaço livre e o atraso de ingestão ao longo do tempo.

```bash
df -h / /srv/orbyflow-data
systemctl list-timers orbyflow-pilot-rolling.timer orbymon-retention.timer
journalctl -u orbyflow-pilot-rolling.service -n 30 --no-pager
systemctl --failed --no-pager
```

Se a conferência de lotes falhar, verificar os serviços orbymon-ip-huawei,
orbymon-flow-rollup-huawei e orbymon-traffic-huawei e a proteção de disco.
O instalador não força a retomada de timers já parados. Em caso de interrupção
entre operações, verificar o journal e quaisquer tabelas com sufixo _roll_old
ou _roll_new antes de intervir. O instalador bloqueia a reaplicação nesse caso.

Para suspender os próximos cortes SQL, usar
`systemctl disable --now orbyflow-pilot-rolling.timer`. A retenção A10 continua
no arquivo /etc/orbymon/retention.env. A suspensão permite novo crescimento.
