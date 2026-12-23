# Calibracao experimental de saida OrbyFlow (23/12/2026)

## Objetivo
Calibrar o SOC usando evidencias coletadas de possiveis ataques, **sem**
mitigar IPs observados e **sem** confundir candidato com ataque confirmado.

A funcionalidade trabalha exclusivamente com informacoes ja gravadas:
- `orby_behavior_long_windows` e `orby_behavior_long_findings` (pre-selecao);
- `orby_behavior_snapshots` e `orby_behavior_chunks` (pares/fatias, carregados por
  `behavior_history.load` com verificacao exata de cobertura);
- `orby_scan_windows` e `orby_scan_findings` (correlacao TCP scan).
  
F4, Telegram, NAT, estados SOC, regras de filtro, roteadores e timers nao sao
tocados. Nenhuma nova tabela ou menu e criada. Resultado nao pode ser
automaticamente enviado por Telegram.

## Criterios auditados
- Exatamente quatro **blocos de 6h nao sobrepostos**: inicio exclusivo, fim
  inclusivo, total 24h. A janela inteira deve ter estado `complete`, cobertura
  `6/6` e snapshots horarios completos. Nao existe resultado parcial.
- Somente candidatos **out/persistent** previamente gravados em ao menos um
  desses blocos. As outras portas do mesmo IP nos snapshots entram na
  medicao multiporta, mas nao passam automaticamente a ser candidatas.
- Recorrencia de cada origem preselecionada nos quatro blocos.
- Quantidade e percentual de **fatias de 10min que apresentam 2+ portas**.
- Ocorrencias `(destino,fatia)` nas quais a mesma origem publica apresentou
  duas ou mais portas de destino. Nao confundir a contagem com "destinos
  distintos" e nao concluir simultaneidade de *um assinante* em pool CGNAT.
- Contagem de sinais no detector `orby_scan_findings` para a mesma origem
  publica, **com cobertura explicita** `orby_scan_windows` (ate 144 janelas
  em 24h). Um sinal nao e confirmacao independente: ambos derivam NetStream.
- Escopo do endereco via perfil existente `ScopeMap.classification_origin`.
  `protected_fallback` NAO e equivalente a cliente dedicado confirmado.
  CGNAT publico NAO identifica assinante sem porta publica de origem e
  mapeamento NAT vigente.

Nao mede falsos positivos, sensibilidade abaixo da pre-selecao, sucesso
de conexao, flags SYN ou origem individual de pool CGNAT. Redes de parceiros
devem ter sua topologia e tabela de portas avaliadas separadamente.

## Consulta no painel ja existente
`Análise Avançada -> Calibração experimental de saída` (consulta GET
explicitamente solicitada, sem pagina nova). Informe opcionalmente IP
publico e fim UTC no formato `YYYY-MM-DDTHH:00:00`.
O link a partir de `Ocorrências de segurança` abre a mesma secao.

## CLI somente leitura no flow

Atualize com o procedimento de preflight do repositorio. Depois:

    cd /opt/orbymon
    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon \
      -p WorkingDirectory=/opt/orbymon \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/opt/orbymon/src \
      /opt/orbymon/.venv/bin/python \
      -m fmn_filters.soc_outbound_calibration \
      --utc-end 2026-12-23T11:00:00 \
      --ip 45.238.171.121

Troque o IP por `45.238.171.6`, `45.238.170.103` ou `45.238.171.120`
para comparar. Remova `--ip` para todas as origens elegiveis. Use
`--json` para exportacao estruturada sem escrita automatica.

**Retencao:** snapshots sao removidos apos ~72h. Um periodo mais antigo
pode estar indisponivel mesmo com achados historicos ainda existentes;
nao inferir ausencia de atividade. O relatorio para no primeiro bloco
incompleto ou inconsistente.

## Limites de seguranca
- Consultas MariaDB com limite de 3 segundos e LIMIT por tabela.
- Maximo 1.000 candidatos de saida, 100 fontes, 120.000 linhas de
  pares/fatias e 5.000 eventos de scan; exceder => falha sem parcial.
- Maximo 30 fontes exibidas (refinar IP para casos com maior volume).
- Nem a pagina nem o CLI fazem INSERT, UPDATE, DELETE, POST ou envios.
- Perfis de origem sao contextuais; a ausencia de perfil fica clara.
- Apenas o proprio operador pode rotular evidencias apos investigacao.

## Validacoes iniciais sugeridas
1. Comparar `45.238.171.121` (6 portas em varias fatias; CGNAT pool) com
   `45.238.171.120` (majoritariamente porta 9200).
2. Verificar cobertura dos quatro blocos e do detector TCP scan.
3. Confirmar que `candidate_ports` e `snapshot_ports` podem diferir
   (ex.: 993 aparece nos snapshots, mas nao nos achados qualificados).
4. Tratar `same_target_multiport_slices` como ocorrencias por
   `destino + fatia`, nao como prova de varredura ou numero de assinantes.
5. Comparar as classificacoes humanas com evidencias independentes,
   antes de alterar limiares e sem disparar Telegram SOC.
