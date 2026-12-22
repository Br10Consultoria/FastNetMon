# SOC: proxima etapa — cache de filtros e observacao comportamental passiva

Mudanca de escopo deliberadamente limitado. Nenhum ajuste automatico de thresholds F4,
NAT A10, BNG Huawei, CGNAT de parceiro, NETMAP, tokens/Telegram, mitigacao e BGP.
As telas existentes de Ocorrencias e Analise Avancada continuam sendo o destino.

## Ganho de desempenho com menor risco

O avaliador `filter_rules.run` antes fazia uma varredura de metadados do
mesmo diretorio de nfcapd para cada uma das regras ativas. Agora coleta os
minutos fechados uma unica vez por rodada e cada regra recorta pelo seu
`last_bucket` e limite `CATCH_UP` (15 minutos). A simulacao `--testar-todos`
tambem compartilha o inventario de arquivos. A medicao do trafego continua
executando filtros nfdump por minuto/regra, sem cache de resultados numericos
entre regras: nao confundir esta melhoria com reducao garantida do custo total.

A comparacao no servidor exige mesma janela e mesmo conjunto de arquivos.
Sem ganho significativo, avaliar uma proxima otimizacao com benchmarks e
paridade das series de PPS/Mbps. Nao habilitar automaticamente todos os 18
filtros; o timer permanece desligado.

## Preparacao da observacao 1h/6h/24h sem ligar timers

Depois do deploy da main por `scripts/update-fleet-safe.sh --apply --dashboards`:

    cd /opt/orbymon
    sudo bash scripts/soc-observation-pilot.sh --check
    sudo bash scripts/soc-observation-pilot.sh --install-passive
    sudo bash scripts/soc-observation-pilot.sh --dry-run

`--check` e somente leitura. `--install-passive` chama os instaladores
ja existentes para criar tabelas/unidades e grants; eles reiniciam o Admin
para expor as consultas, mas NAO iniciam os timers comportamentais. Requer
janela operacional para o restart do painel. `--dry-run` executa a analise
1h via systemd-run com `Nice=10` e prazo de 180 segundos, sem gravar nem
enviar notificacoes. Pode levar dezenas de segundos e deve ser evitada em
horarios de pico.

Conferir as unidades antes e depois:

    systemctl is-enabled orbymon-behavior-watch.timer orbymon-behavior-long.timer
    systemctl is-active orbymon-behavior-watch.timer orbymon-behavior-long.timer

O esperado no piloto e `disabled` ou `static`/nao habilitado e `inactive`.
A ausencia de dados 6/24h ate acumular janelas completas nao e falha.
Nenhuma notificacao de varredura ou C2 passa a ser enviada por este piloto.

## Teste de codigo isolado

    cd /opt/orbymon
    git fetch origin feat/soc-filtros-cache-observacao-20261222
    git worktree add --detach /tmp/orbyflow-soc-cache FETCH_HEAD
    cd /tmp/orbyflow-soc-cache
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest -v tests.test_filter_rules_cache tests.test_filter_rules
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q
    bash -n scripts/soc-observation-pilot.sh

Todos os testes precisam passar antes do deploy. Uso do worktree nao altera
`/opt/orbymon`; a aplicacao ocorre separadamente com o update-fleet-safe.

## Fase seguinte: notificacoes de alta confianca

Nao inclusa nesta entrega. Antes de alterar o Telegram, auditar ocorrencias
reais com cobertura, baseline comparavel, persistencia, sentido, IP privado
NAT correlacionado, porta publica e UTC quando envolver parceiros. C2/IOC e
consumo de NAT nao provam ataque isoladamente. Prever teste A/B em
observacao antes de ligar qualquer regra de novo aviso.
