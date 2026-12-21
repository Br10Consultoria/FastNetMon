# Homologacao — triagem SOC segura (21/12/2026)

## Limite desta entrega

Triagem **somente informativa** no Admin existente, em Ocorrencias de seguranca e seu detalhe.
Sem alteracoes nas regras F4, limites, assinaturas, NAT do A10, NAT de parceiros,
Huawei, Radius, notificacoes Telegram, mitigacao, BGP e coletores. Eventos antigos
continuam preservados e as severidades historicas permanecem iguais.

A triagem distingue:
- NAT A10: contadores operacionais de portas, sem conclusao de DDoS.
- C2/proxy: contato com IOC, sem conclusao de ataque, infeccao ou proxy nao autorizado.
- F4 TCP entrada: quando picos com pacotes estimados grandes, poucas origens e
  baixa proporcao SYN observada sao compativeis com transferencia de dados,
  com **pico de SYN preservado ao agrupar** multiplos eventos da mesma ocorrencia;
  sinaliza revisao humana; **nao suprime alarmes e nao declara inocencia**.
- F4/filtros demais: exige conferencia de baseline, persistencia, direcao e cobertura.

Para NAT de parceiro, IP publico sozinho nao identifica usuario; protocolo,
porta publica, UTC e mapa valido sao indispensaveis. Em `cgnat_subscriber`,
`subscriber_ip` pode conter o privado mesmo se `top_subscribers` for vazio.
Porta 0 do rollup nao significa pacote real na porta zero.

A simulacao `filter_rules --testar-todos` agora mostra tempo por regra, sem
ativar filtros, gravar incidentes ou notificar. **Nao houve otimizacao do
avaliador real**: identificar gargalos antes de tentar habilitar 18 regras.

## Testar em worktree isolado (sem deploy)

    cd /opt/orbymon
    git fetch origin feat/orbyflow-triagem-soc-segura-20261221
    git worktree add --detach /tmp/orbyflow-triagem-stage FETCH_HEAD
    cd /tmp/orbyflow-triagem-stage
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest -v tests.test_soc_triage tests.test_attack_correlation
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest -v tests.test_admin_panel
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q

Opcionalmente simular os 18 filtros na branch, sem tokens Telegram:

    cd /tmp/orbyflow-triagem-stage
    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon \
      -p WorkingDirectory=/tmp/orbyflow-triagem-stage \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/tmp/orbyflow-triagem-stage/src \
      /opt/orbymon/.venv/bin/python -m fmn_filters.filter_rules --testar-todos 30

O worktree precisa ser legivel para `orbymon` (pasta /tmp com permissoes
normais), e o nfdump instalado. O simulador pode consumir CPU por mais de um
minuto; NAO habilitar timers de 1 minuto antes de medir a execucao real.

## Consultas somente leitura para identificacao CGNAT

    mariadb orbymon -e "
    SELECT event_time, local_ip, subscriber_ip, scope, pool, pps, mbps, syn_ratio
    FROM orby_attack_events WHERE detection='flow'
      AND local_ip IN ('45.238.171.68','45.238.170.189')
      AND event_time >= '2026-12-21 00:00:00'
      AND event_time <  '2026-12-22 00:00:00'
    ORDER BY event_time DESC;"

## Proxima etapa apos testes

- Homologar com incidentes reais e validar etiquetas em UI.
- Medir custo de cada filtro por numero de arquivos, tempo e limites;
  nenhuma regra ativada de surpresa.
- Criar politica de notificacao somente com evidencias independentes,
  sob teste separado e ativacao explicita. Nao alterar historicos.
