# SOC — revisão manual sem F4 e simulação opt-in (22/12/2026)

## Motivação
O piloto de 6h/24h encontrou no destino `187.87.201.139`
TCP/3389 uma persistência distribuída qualificada (51 origens,
6/6 horas na janela de 14h UTC), mas `orby_attack_events`
não tinha F4 correspondente no intervalo de 08h–14h UTC.
O timer `orbymon-filter-rules.timer` está desativado; logs
de 18/12 apontaram envio de 10 mensagens por ciclo e erro
Telegram `Bad Request: chat not found`.
**Não reativar o F4 só para suprir a lacuna.**

## Novo fluxo
Mantém `fmn_filters.soc_notification_preview` em modo exclusivamente
de leitura, sem cron/timer, sem migração, escrita ou Telegram:

- Entrada distribuída forte com janela completa 6/6 e
  correspondência F4 exata: `NOVO_NA_SIMULACAO` ou
  `REPETIDO_NA_SIMULACAO` (continua sem enviar).
- Entrada forte 6/6 **sem F4**: `REVISAO_MANUAL_PRIORITARIA`
  se não houve a mesma assinatura forte no histórico anterior,
  ou `REVISAO_MANUAL_REPETIDA` se já houve no período
  de consulta de até 24h. **Nunca é proposta de Telegram.**
- Saídas por IP público do parceiro e candidatos fracos:
  `DESCARTADO` para aviso automático; investigação contextual
  continua disponível na Análise Avançada.
- Truncamento das consultas ou histórico incompleto:
  `DADOS_INCOMPLETOS`; não alegar ausência de ataque.
- A identidade da revisão é a combinação protocolo, direção,
  rede, espécie de comportamento, IP observado e porta do
  serviço. Não identifica assinante em CGNAT sem IP público,
  porta pública de origem, protocolo, timestamp UTC e mapa
  NAT MikroTik/A10 efetivo.

## Tela existente
Em **Operação → Ocorrências de segurança** (`/ataques`),
usar o link **Consultar última janela 6h (somente leitura)**.

- A consulta é opt-in `?soc_preview=1`; o carregamento habitual
  da página não consulta o simulador.
- Exibe as classificações, sinais por hora e motivos;
  o link **Análise Avançada** abre a consulta existente
  pré-preenchida por IP/sentido/protocolo. A porta é mostrada
  e deve ser conferida no filtro do relatório.
- O resumo comportamental tem janela própria, independente
  dos filtros de eventos do formulário de ocorrências.
- Nenhum registro F4 ou novo incidente é criado; não é
  veredito de ataque nem prova de acesso remoto bem-sucedido.

## CLI manual, sem alertas
Na instalação oficial `/opt/orbymon`, após atualização:

    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon -p Nice=10 \
      -p WorkingDirectory=/opt/orbymon \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/opt/orbymon/src \
      /opt/orbymon/.venv/bin/python \
      -m fmn_filters.soc_notification_preview

A execução não depende do serviço F4 estar habilitado.
A deduplicação da simulação compara historicamente janelas
qualificadas, **não confirma avisos efetivamente entregues**
e por isso não autoriza ativar Telegram sem sistema de
idempotência persistente.

## Atualização segura

    cd /opt/orbymon
    sudo bash scripts/update-fleet-safe.sh --check
    sudo bash scripts/update-fleet-safe.sh --apply

O atualizador executa testes em worktree isolado e reinicia o
painel Admin. Não usar `--dashboards`; não há alteração Grafana.

Manter ativos somente os timers de observação
`orbymon-behavior-watch.timer` e
`orbymon-behavior-long.timer`; deixar
`orbymon-filter-rules.timer` desativado.
