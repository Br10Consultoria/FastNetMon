# OrbyFlow — Etapa 2A: evidência e correlação (observação read-only)

Objetivo: validar a confiabilidade das métricas antes de enviar Telegram como
se cada pico fosse um ataque. **Esta etapa não cria eventos, não envia Telegram,
não modifica as regras F4 existentes e não mitiga tráfego.**

## Dados medidos

Fonte: `orby_flow_minute` de Huawei/NetStream já gravada pelo rollup F4.
O comando consulta uma única combinação explícita de IP protegido, escopo,
sentido e protocolo; não soma duas faces da coleta ou dois escopos CGNAT.
Contadores `packets` e `bytes` já usam `counter_multiplier` do servidor.
Para permitir candidatura exploratória, exige também que a instalação tenha
`strict_edge_direction=true` **e** `observation_ifindexes` definidos
para aquele sentido. Sem essa evidência, a correlação informa
`insufficient_data` porque pode haver duplicação das faces do Huawei.
**Não habilite strict_edge_direction às cegas**: valide antes os campos
exportados e as interfaces no BNG; esta etapa apenas lê a configuração.

Agrupamento por 5 minutos:
- PPS estimado = soma de pacotes estimados / **300 s**.
- Mbps estimado = 8 × soma de bytes estimados / 300 / 10⁶.
- Registros de fluxo/s = soma de `flows` / 300 (não é conexão/s).
- IPs remotos distintos = `COUNT(DISTINCT remote_ip)` durante **toda
  a janela**; não somar cardinalidades de minutos independentes.
- Portas observadas = contagem das portas retidas no rollup F4. Portas
  efêmeras podem ser zeradas; não são critério de confirmação.
- Minutos presentes no rollup/global por janela: ausência impede classificar.
  Isso **não certifica** que a exportação do Huawei esteja completa.

O baseline é calculado com janelas de 5 minutos da mesma entidade/sentido/
protocolo nas horas anteriores. Exige pelo menos 12 janelas completas;
a observação atual exige **três janelas completas e consecutivas**.
Exibe mediana, p95 e razões observadas/p95. Ainda não é baseline sazonal
por dia da semana, horário e POP; exige calibração e histórico adicional.

## Limiares

**Não há limiares universais embutidos que determinem um ataque.**
Sem `--policy`, os dados são publicados como
`baseline_ready_for_calibration` (ou `insufficient_data` quando necessário).

Uma política explícita (JSON) pode ser usada somente para simulação,
com os campos `min_pps`, `min_mbps`, `min_remote_ips`,
`pps_over_baseline_p95`, `remotes_over_baseline_p95`.
Esses valores **têm de ser derivados das medições da rede e revistos pelo
operador**. A política exige que taxa, diversidade e persistência se
verifiquem juntas, mas a classificação continua
`correlated_candidate_unverified`, e `telegram_allowed=false`.
Não se deve equiparar ao ataque confirmado.

## Semântica das flags TCP (correção)

A coluna legada `syn_packets` do F4 contabiliza **pacotes estimados
pertencentes a fluxos com flags agregadas exatamente `S`**. Isso **não
é uma captura direta de SYN individuais**, nem um SYN PPS.
A compatibilidade da coluna e dos limites `min_syn_ratio` foi preservada;
a apresentação Telegram foi corrigida para indicar o significado e
não chamar o alerta F4 de ataque confirmado. Os vetores inferidos na
análise secundária são hipóteses, não laudos. Antes de usar a proporção
de flags como condição de alerta de alta confiança, será necessário
adicionar verificações de outros dados.

## Pré-teste isolado da branch

```bash
cd /opt/orbymon
git fetch origin feat/attack-evidence-correlation-observe-20261221
git worktree add --detach /tmp/orbyflow-attack-evidence   origin/feat/attack-evidence-correlation-observe-20261221
cd /tmp/orbyflow-attack-evidence
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -p test_attack_evidence.py -v
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q
```

Após testes, para **inspeção somente leitura de uma entidade** (antes de
integrar à `main`), ainda no worktree:

```bash
cd /tmp/orbyflow-attack-evidence
systemd-run --quiet --wait --pipe --collect \
  -p User=orbymon \
  -p EnvironmentFile=/etc/orbymon/pipeline.env \
  -p Nice=10 -p IOSchedulingClass=idle \
  --setenv=PYTHONPATH=/tmp/orbyflow-attack-evidence/src \
  /opt/orbymon/.venv/bin/python -m fmn_filters.attack_evidence \
  --ip 45.238.171.3 --scope dedicated --direction out --protocol tcp
```

Troque o IP/escopo/direção/protocolo por uma entidade sob auditoria.
No servidor com exportação Huawei ingress/egress ainda não validada, é
normal que a classificação fique como `insufficient_data` mesmo com
tráfego e baseline: isso evita chamar uma possível dupla contagem de ataque. O
comando executado via systemd carrega as credenciais já usadas pelo pipeline
sem exportá-las no terminal. As SELECTs têm timeouts de 10 s e 5 s; não
cria alertas, não grava estado e não lê credenciais Telegram. O arquivo
bidir.json fornece a fonte e o fator já aplicado pelo rollup.

Se usar política calibrada, informe `--policy /caminho/da/politica.json`;
o relatório continua sem alertar. Nunca reutilize um limiar de IP
dedicado para pool CGNAT inteiro.

## Desempenho da consulta F4 no MariaDB

Em rede com alta cardinalidade por IP, o SELECT que faz
`COUNT(DISTINCT remote_ip)` em **24 horas** pode ser interrompido pelo
MariaDB com erro **1969 / max_statement_time exceeded**.

A versão desta branch usa o índice já existente
`ix_flow_local_time (local_ip,bucket_utc)`, limita cada consulta detalhada
a inicialmente 60 minutos e divide blocos em caso de erro 1969 até 5 minutos.
Também divide a consulta de presença global quando necessário, com limite
global de 90 segundos e de 120 consultas por execução.

**Não aumentar o timeout global do banco** nem criar índice na tabela
volumosa enquanto coleta estiver ativa sem revisão do plano `EXPLAIN`.
O código não altera índices nem executa qualquer escrita.

Para validação inicial, após atualizar o worktree, testar apenas 2 horas
e depois ampliar para 24h se a execução for segura:

```bash
cd /tmp/orbyflow-attack-evidence
systemd-run --quiet --wait --pipe --collect \
  -p User=orbymon -p EnvironmentFile=/etc/orbymon/pipeline.env \
  -p Nice=10 -p IOSchedulingClass=idle \
  --setenv=PYTHONPATH=/tmp/orbyflow-attack-evidence/src \
  /opt/orbymon/.venv/bin/python -m fmn_filters.attack_evidence \
  --ip 45.238.171.3 --scope dedicated --direction out \
  --protocol tcp --baseline-hours 2
```

Se **até uma janela de 5 minutos** exceder o limite individual,
a análise interrompe sem apresentar resultado parcial, e deve-se inspecionar
`EXPLAIN`/cardinalidade antes de qualquer alteração no banco.
O relatório não liga Telegram ou qualquer mitigação.

## Pendências antes de Telegram de alta confiança

1. Conferir que janelas F4 e exportador Huawei não estão incompletos
   (saúde do coletor, contadores de amostragem e interfaces realmente
   exportadas).
2. Baseline sazonal e por entidade/scope/POP (não apenas p95 24 h).
3. Corroboração com NetStream detalhado e, quando possível, status
   real do alvo/serviço para diferenciar impacto de anomalia.
4. Políticas calibradas em dados reais com avaliação de falsos positivos
   (CDN/QUIC/backup/trânsito). Separar ataque volumétrico de varredura.
5. Só então, opt-in Telegram deduplicado com evidências anexas.
   Não ativar mitigação automática.
