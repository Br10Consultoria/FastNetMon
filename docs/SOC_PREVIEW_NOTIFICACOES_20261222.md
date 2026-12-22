# SOC — simulador read-only de notificacoes com deduplicacao (22/12/2026)

## Objetivo
Experimentar uma politica conservadora de aviso SOC **sem ativar o envio**:
somente leitura de MariaDB, sem migracao de schema, sem timer, sem
Telegram, sem armazenamento de "enviado", sem mitigacao e sem nova pagina.

Comando manual na instalacao oficial:

    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon -p Nice=10 \
      -p WorkingDirectory=/opt/orbymon \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/opt/orbymon/src \
      /opt/orbymon/.venv/bin/python -m fmn_filters.soc_notification_preview

Para janela historica especifica, acrescentar:
`--utc-end 2026-12-22T14:00:00`.
Para JSON estruturado: `--json`.

## Criterios conservadores
Amostra somente a ultima janela **6h complete 6/6**. Examina no maximo
100 achados (falha, sem resultado parcial, se ultrapassado).
- Saida `out`, tipicamente IP publico compartilhavel por CGNAT
  MikroTik/A10: `DESCARTADO` para notificacao automatica.
  A atividade permanece disponivel para investigacao e relatorio
  IP publico + protocolo + porta publica + horario UTC.
- Entrada `in`: exige `kind=distributed`, IP de destino, TCP/UDP,
  porta do servico conhecida, pelo menos 24 origens distintas,
  12 fatias, 4 horas ativas e 4 horas com sinal qualificado,
  `low_volume=false`. Sem esses dados: `DESCARTADO`.
- Mesmo quando persistente, exige evento F4/flow/filter real
  **com mesma porta local, protocolo, alvo e sentido de entrada** na
  janela [fim-6h, fim). Nao presume que SYN/protocolo comprovam login
  ou comprometimento.
- `SEM_F4_CORRESPONDENTE`: nao emite alerta com NetStream isolado.
  Um F4 agregado com porta zero nao casa com 3389 por inferencia.
- `NOVO_NA_SIMULACAO`: identificacao qualificada na cobertura
  consultada sem correspondencia qualificada anterior (24h).
- `REPETIDO_NA_SIMULACAO`: mesmo alvo, rede, sentido, protocolo,
  porta e tipo de comportamento qualificados em janela anterior
  com evento F4; proposta de supressao.
- `DADOS_INCOMPLETOS`: limite de consultas excedido, impedir
  classificacao incompleta como silencio.
- Resultados de 24h em `warming` nao impedem testar seis horas,
  mas nao significam que a cobertura historica geral e completa.
- Deduplicacao e uma **simulacao reconstruida pelo historico**
  de 24h, NAO uma fila persistente de envios. Sem registro
  transacional de entrega, NAO habilitar Telegram a partir desta
  simulacao: reinicios ou retencao podem alterar a visao de novidade.

## Seguranca
O codigo so executa SELECT com timeout 3s, limites de
linhas/intervalos e conexao MariaDB com rollback ao sair.
Nao muda `orby_attack_events`, `orby_behavior_long_*`, F4,
CGNAT, NAT, BNG, alertas, timers ou dashboards.
Os detectores F4 e comportamento usam potencialmente o
mesmo NetStream: correspondencia **nao e sensor independente**
nem confirmacao automatica de ataque.

Primeira comparacao observada:
- 13h UTC: 7 candidatos de seis horas
- 14h UTC: 6 candidatos; RDP entrada 187.87.201.139:3389
  705 -> 732 registros em janelas moveis (nao aumento incremental).
- 45.238.171.6 TCP/21 deixou de satisfazer limiar; nao significa
  necessariamente que o trafego parou.

## Publicacao
Somente depois do preflight completo:

    cd /opt/orbymon
    sudo bash scripts/update-fleet-safe.sh --check
    sudo bash scripts/update-fleet-safe.sh --apply

Nao ha necessidade de `--dashboards` nem de reiniciar timers manualmente.
Os resultados da simulacao devem ser revisados antes de qualquer
futuro workflow de Telegram com estado de idempotencia real.
