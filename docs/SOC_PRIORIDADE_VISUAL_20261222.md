# OrbyFlow SOC — prioridade operacional visual (22/12/2026)

## Objetivo
Aprimorar **o card Triagem preliminar** do detalhe de ocorrencias
(`/ataques/detalhe`) com 3 classes informativas:

- **Investigacao prioritaria**: somente uma ocorrencia F4 de fluxo/filtro de
  **entrada**, com alvo e porta do servico definidos, que coincida com
  historico 6h completo do mesmo IP/sentido/TCP ou UDP/porta e achado
  distribuido com pelo menos 24 origens, 12 fatias de 10 minutos,
  4/6 horas ativas e 4/6 horas com sinal qualificado, sem marcador
  `low_volume`. Exemplo operacional: 187.87.201.139 TCP/3389.
- **Comportamento suspeito**: achado horario/historico menos consistente,
  varredura/fluxo que merece avaliacao, ou atividade de IP publico
  compartilhado. **Nenhum cliente atribuido por IP publico sozinho.**
- **Informacao contextual**: contato C2/reputacao isolado, alerta de
  consumo de portas NAT, trafego TCP volumoso compativel com transferencia
  de dados, falta de ocorrencia, ou evidencia sem base suficiente.

Essas classes NAO sao vereditos de ataque. Estado permanece sob
`investigacao_humana`; nao aumenta severidade gravada, nao habilita
Telegram, nao muda os timers, F4, mitigacao, BNG, A10 ou NAT.
F4/scan/behavior podem compartilhar a MESMA fonte NetStream.

## Limites e evidencias
O classificador recebe somente o evento ja lido, a triagem existente e a
correlacao existente, **sem novas consultas SQL**. A consulta de 6/24h
ja filtra IP, protocolo, sentido, porta de servico e janela UTC.
Somente janelas historicas `complete` permitem prioridade:
`warming`, `gap`, `policy` e falta de dados nunca sao prova de
normalidade. Mesmo uma janela agregada completa nao confirma o mesmo
minuto ou o sucesso de autenticacao.

Para IP publico de saida como 45.238.171.6 (/29 do parceiro):
pode haver multiplos assinantes e varios servicos. Atribuicao requer
protocolo, **porta publica de origem**, horario UTC e mapa estatico
MikroTik do parceiro; no A10, verificar registros NAT efetivos.
A prioridade visual para IP de saida compartilhavel fica no maximo
em **Comportamento suspeito**, jamais identifica o responsavel.

## Validacao segura no servidor

    cd /opt/orbymon
    sudo bash scripts/update-fleet-safe.sh --check
    sudo bash scripts/update-fleet-safe.sh --apply
    git log -1 --oneline
    systemctl is-active orbymon-admin.service orbymon-a10-nat.service orbymon-nfcapd@huawei.service
    systemctl is-active orbymon-behavior-watch.timer orbymon-behavior-long.timer

O `--apply` executa a suite Python e sintaxe Bash num worktree isolado.
Nao ha alteracoes de dashboards Grafana (nao usar `--dashboards`).

Apos a atualizacao, em **Operacao -> Ocorrencias de seguranca ->
detalhe de ocorrencia**, verificar a secao `Prioridade operacional
— classificacao visual` abaixo da triagem preliminar. Nao cria rota,
dashboard, aviso Telegram ou novos incidentes.
