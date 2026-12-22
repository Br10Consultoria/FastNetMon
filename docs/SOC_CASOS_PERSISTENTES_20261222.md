# OrbyFlow SOC — casos persistentes e decisões operacionais (22/12/2026)

## Escopo seguro
Esta etapa **não** ativa o timer F4, Telegram, mitigação, NAT, A10, BNG
nem novos timers. O simulador SOC existente continua somente leitura
**por padrão**. A persistência exige comando `--sync-cases` ou clique
explícito, autenticado e protegido por CSRF no painel existente.

Base de observação: NetStream Huawei em janelas agregadas 6h;
a classificação **não confirma** ataque, autenticação bem-sucedida
ou identidade individual de assinante CGNAT.

## Estrutura MariaDB
Migração idempotente `sql/soc_cases.sql`, aplicada pelo atualizador padrão.

- `orby_soc_cases`: identidade SHA-256 do IP observado, direção,
  protocolo, porta, contexto de rede e tipo de comportamento;
  primeiro/último **fim de janela UTC** registrado, estado do operador,
  total de observações distintas, métricas recentes e última nota.
- `orby_soc_case_observations`: histórico idempotente, chave
  `(case_id,bucket_end)`. Reprocessar a mesma janela não aumenta
  contador nem cria outra observação.
- `orby_soc_case_decisions`: transições e notas, operador e hora UTC.
  Cada decisão é transacional com a mudança de estado.

O estado inicial é **new**, podendo ser alterado pelo operador para
**in_review** ou **closed**. Encerrar exige justificativa; novos
registros não reabrem automaticamente. Se houver observação posterior
ao encerramento, o painel indica **atividade após encerramento** para
o operador reavaliar e reabrir explicitamente.

A identidade é do alvo observado + serviço, **não do assinante**.
Saída por IP público de parceiro (ex. 45.238.171.6) não produz
caso persistente automático; exigiria evidência NAT apropriada
com IP, protocolo, porta pública de origem e horário UTC.

## Execução

### 1. Atualização segura com backup
Na instância oficial `flow`:

    cd /opt/orbymon
    sudo bash scripts/update-fleet-safe.sh --check
    sudo bash scripts/update-fleet-safe.sh --apply

O `--apply` testa toda a suíte antes do fast-forward, cria backup privado
e migra o schema idempotentemente; depois reinicia apenas Admin.
Os novos dados de casos são salvos nos próximos backups do
`update-fleet-safe`, quando existirem.
Não é preciso `--dashboards`.

### 2. Simulação somente leitura
A execução sem opção permanece inalterada e tem `avisos_enviados=0`:

    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon \
      -p WorkingDirectory=/opt/orbymon \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/opt/orbymon/src \
      /opt/orbymon/.venv/bin/python \
      -m fmn_filters.soc_notification_preview

### 3. Persistência explícita, sem Telegram
**Somente após validar a simulação**, acrescente `--sync-cases`
ao mesmo comando. A execução registra apenas revisões fortes de
entrada com janela 6/6 completa; ignora `DESCARTADO` e
`DADOS_INCOMPLETOS` e nunca cria incidentes F4.

Repetir a mesma janela é idempotente. Use `--json` para saída
estruturada e `--utc-end YYYY-MM-DDTHH:00:00` se quiser registrar
uma janela histórica conhecida.

### 4. Interface existente
Em **Operação → Ocorrências de segurança** (`/ataques`):

- **Consultar última janela 6h**: consulta read-only.
- **Registrar casos qualificados desta janela**: POST explícito com
  CSRF, usando a janela **mais recente**; sem Telegram.
- **Casos SOC registrados**: estado, primeira e última janela UTC,
  contagem de observações, métricas, revisão, indicação de atividade
  posterior ao encerramento.
- **Salvar decisão**: estado `Novo`, `Em análise`, `Encerrado`
  + nota (obrigatória para encerrar), somente POST com CSRF.
- **Histórico recente de decisões**: auditoria de operador e motivo.
- **Análise Avançada**: investigação no painel já existente.

A consulta de casos e o simulador são **opt-in**: carregamento normal
de `/ataques` não consulta as tabelas SOC. Não foram criados
menus, dashboards, timers, novos endpoints ou rotas.

## Validação
Após o update:

    mariadb orbymon -e "
      SHOW TABLES LIKE 'orby_soc_%';
      SELECT state,ip,protocol,port,observation_count,
             first_seen_utc,last_seen_utc
      FROM orby_soc_cases ORDER BY last_seen_utc DESC LIMIT 20;
    "

Antes da primeira sincronização a lista de casos deve estar vazia,
mesmo com os detectores de comportamento ativos. Isso é esperado.
Nenhuma ação SOC nova envia mensagens Telegram, nem tem
controle de entrega/transporte de notificações. A política de
notificação real permanece **desativada** até um projeto separado
de fila de entrega e idempotência.

O timer `orbymon-filter-rules.timer` deve permanecer
`disabled/inactive` enquanto seu envio antigo não for separado.
