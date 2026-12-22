# SOC — historico 6/24h na correlacao existente (22/12/2026)

## Objetivo
Exibir resultados persistidos de `orby_behavior_long_windows` e
`orby_behavior_long_findings` no bloco **Correlação de detecções**
da rota existente `/ataques/detalhe`. Sem novo painel, evento,
alerta Telegram, alteração de limiares ou mitigação.

## Segurança da interpretação
- Só lê achados de janelas com `state=complete`. Estados
  `warming`, `gap`, `policy`, `limit` e janela ausente
  aparecem como cobertura, e nunca como "nenhum ataque".
- A janela histórica é agregada: `(bucket_end - horizon, bucket_end]`.
  Para um incidente, utiliza somente a janela concluída cujo encerramento
  esteja entre o começo da ocorrência (com tolerância de 10 minutos)
  e até uma hora após o fim (com tolerância de 10 minutos).
  **Não** cruza sinais de dias posteriores e **não** afirma coincidência
  exata de minuto.
- Para cada horizonte 6/24h, seleciona no máximo 1 janela e 10 achados
  deste mesmo IP, sentido e protocolo (quando especificado).
  Se conhecida, exige também a porta do serviço: entrada usa
  `local_port` (destino monitorado), saída usa `remote_port`
  (porta de destino remoto). Porta de origem efêmera/NAT não é tratada
  como porta do serviço. O filtro por porta também vale para
  `orby_behavior_findings` de 1h.
- Consultas parametrizadas, com limite de 2 segundos por consulta;
  dados JSON malformados são sinalizados como cobertura incompleta.
- Para `entity_col=subscriber_ip` privado, não cruza achados
  agregados por IP público, pois não possui vínculo NAT comprovado.
  Mesmo para IP público de saída, diferentes portas, horários e
  usuários podem representar assinantes distintos. A atribuição
  exige protocolo, porta pública efetiva, timestamp UTC e mapeamento
  A10/MikroTik correspondente.
- Mostra `active_hours`, `hourly_qualified`, quantidade de
  pares remotos/fatias/registros e baixo volume. Os valores são
  evidência estatística, não número de ataques, pacotes ou logins.
- O resultado **não muda** `corroborated`, `verdict`, severidade
  do evento ou comportamento Telegram. F4/scan/behavior usam
  potencialmente a mesma fonte NetStream e não são confirmação
  independente. Nem C2 sozinho é prova de infecção.

## Contexto validado
Às 13h UTC de 22/12/2026, a janela 6h foi
`complete 6/6`: 1.276 pares/fatias e 7 candidatos.
O alvo `187.87.201.139:3389` teve 47 origens, 36 fatias,
705 registros amostrados, 6/6 horas ativas e 6/6 horas com
sinal qualificado. O IP público `45.238.171.6` apareceu em
22/21/23/3389/3306; por ser CGNAT de parceiro com MikroTik,
**não** se conclui que o tráfego veio do mesmo assinante.
A janela 24h estava `warming 14/24`.

## Atualização do servidor
O mantenedor deve usar o preflight seguro em produção:

    cd /opt/orbymon
    sudo bash scripts/update-fleet-safe.sh --check
    sudo bash scripts/update-fleet-safe.sh --apply

O apply só deve avançar com suíte unitária, sintaxe Bash e verificações
bem-sucedidas. Verificar commit `main`, serviços Admin, A10, NetStream
Huawei e timers comportamentais. Não é necessário `--dashboards`:
não há alteração de JSON Grafana.

Para validação visual, acessar **Operação → Ocorrências de segurança →
detalhe de ocorrência** e verificar, dentro do bloco existente de
correlação, os estados 6h/24h e achados por porta. A existência de
resultados depende de haver ocorrência F4 no intervalo coberto pelo
histórico. A lista de candidatos que não geraram ocorrência F4 continua
nas tabelas de comportamento e não cria uma ocorrência artificial.
