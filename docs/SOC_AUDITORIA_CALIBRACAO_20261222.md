# OrbyFlow SOC — auditoria de calibração sem alterar políticas (22/12/2026)

## Propósito
Casos como `187.87.201.139 TCP/3389` são **amostras para validar
o OrbyFlow**, não uma solicitação de consertar o RDP ou aplicar mitigação.
Precisamos verificar cobertura, persistência, repetição, seletividade
e qualidade da classificação antes de considerar notificações reais.

Os logs de preflight `Ran 951 tests ... OK (skipped=39)` incluem
mensagens de falhas simuladas em testes de C2, scan e Telegram. Elas
não devem ser interpretadas como incidentes de produção. O texto
`server=db-live user=orbymon@%` é saída de um teste unitário
da verificação do MariaDB, não necessariamente a configuração
real do servidor.

## O que a auditoria mede
`fmn_filters.soc_calibration` consulta **somente** agregados
`orby_behavior_long_windows` e `orby_behavior_long_findings`,
sempre com tempo UTC, consultas limitadas, e sem alterar nada.

- Cobertura: número de janelas 6h `complete/6` versus horas
  esperadas, estados de lacuna, aquecimento, troca de política,
  limite, falta de janela.
- Pré-seleção: total de achados já registrados, sentido entrada
  e saída, metadados incompletos.
- Persistência forte atual: observações que passam no mesmo filtro
  6h de produção (`_strong`), quantidade de **assinaturas únicas**
  de alvo/porta/rede/protocolo e observações repetidas.
- Cenários sombra mais restritivos: 24 origens/12 fatias/4h,
  36 origens/18 fatias/5h, 48 origens/24 fatias/6h,
  sempre com a regra base de entrada e 6h completos.
  Reportar quantidade de observações e assinaturas sem
  aplicar alteração alguma aos limiares.
- As 20 assinaturas mais recorrentes entre janelas sobrepostas
  servem como amostras para inspeção, não como ataques confirmados.

**Limitação essencial:** os achados históricos já passaram pela
pré-seleção do detector e foram agregados em janelas rolantes.
Por isso os cenários sombra **não medem sensibilidade para
limiares menores nem quantos ataques reais foram perdidos**.
Sem rótulos independentes de operadores (confirmado, legítimo,
inconclusivo), não existe estimativa confiável de precisão,
falsos positivos ou falsos negativos. Não publicar percentuais
enganosos. Fontes F4/scan/comportamento podem ter o mesmo
NetStream, portanto concordância não equivale a confirmação
independente. F4 desligado significa ausência esperada de
corroboração F4, não falha da detecção comportamental.

## Como executar no flow

Após `scripts/update-fleet-safe.sh --apply` validar testes:

    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon \
      -p WorkingDirectory=/opt/orbymon \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/opt/orbymon/src \
      /opt/orbymon/.venv/bin/python -m fmn_filters.soc_calibration

Para janela histórica fixada:

    ... -m fmn_filters.soc_calibration --utc-end 2026-12-22T18:00:00 --hours 24

Opção `--json` fornece relatório estruturado e só imprime dados,
sem criar/atualizar casos ou disparar Telegram.

Na UI: **Operação → Ocorrências de segurança → Auditar calibração
(24h)**, no card SOC já existente, consulta opt-in.

## Política de decisão
Não recalibrar com uma única amostra RDP; usar múltiplos serviços,
direções, redes e períodos, inclusive janelas com cobertura limitada.
Só propor mudança de limiar após comparar estabilidade, contexto,
concordância temporal e amostras verificadas por humano. Monitorar
principalmente o efeito sobre sinais legítimos e falsos alarmes, e
preservar as exceções de CGNAT de parceiros.

F4 antigo, Telegram SOC, mitigação e novos timers **permanecem
desativados**. Esta PR não cria tabelas, migrações, tarefas
programadas, rotas, dashboards ou menus novos.
