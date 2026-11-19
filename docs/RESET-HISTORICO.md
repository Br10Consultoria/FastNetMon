# Zerar historicos do OrbyFlow sem reinstalar

Este procedimento apaga os registros antigos de trafego e eventos para recomecar uma nova janela de coleta. **A exclusao e irreversivel e NAO cria backup**, por solicitacao do operador.

## O que apaga

- Tabelas de historico MariaDB: trafego, pares IP F2, rollup F4, CGNAT, alertas, ataques, linha de base calculada, amostras, incidentes, ingestao e checkpoints.
- Dados das tabelas ClickHouse de historico de fluxos e pares IP, alem do checkpoint de sincronizacao.
- Capturas nfcapd de todos os coletores, logs NAT por hora, spool ClickHouse, logs A10 rotacionados e conteudo atual do arquivo A10 gerenciado pelo rsyslog.

Os timers de processamento e analise sao interrompidos durante a limpeza. Os receptores NetFlow e A10 tambem. Ao finalizar (ou falhar), os servicos anteriormente ativos sao retomados; unidades inativas nao sao ativadas.

## O que preserva

- Configuracoes do Huawei, blocos/ASN, IPs/pools, regras, excecoes, usuarios, conexoes, RADIUS, fontes de reputacao, perfis de alertas e mitigacao.
- Esquemas/bancos MariaDB e ClickHouse e suas credenciais.
- Dashboards Grafana, usuarios, integracoes Telegram e software instalado.
- Syslog e journal do sistema operacional, backups ja existentes e arquivos sem relacao com OrbyFlow.

Importante: nenhum backup novo e criado. O timer de backup existente e pausado durante a limpeza e retorna ao estado anterior depois.

## Antes do reset: corrigir nfdump 1.7.3

A versao nfdump 1.7.3/1.7.4 pode interpretar contadores de bytes incorretamente no JSON. Corrija o leitor antes de comecar o novo historico:

    cd /opt/orbymon
    sudo bash scripts/setup-nfdump-fixed.sh --check
    sudo bash scripts/setup-nfdump-fixed.sh

O instalador substitui somente o leitor nfdump em /usr/local/bin e preserva o coletor nfcapd existente.

## Simulacao e execucao

    cd /opt/orbymon
    sudo /opt/orbymon/.venv/bin/python scripts/reset-history.py
    sudo /opt/orbymon/.venv/bin/python scripts/reset-history.py --execute

A primeira chamada mostra o plano e nao modifica arquivos. A segunda apaga os historicos permanentemente, sem criar backup.

Nao utilizar DROP DATABASE, rm -rf em /var/lib/mysql, ou TRUNCATE fora da lista controlada.

## Confirmacao

    systemctl is-active orbymon-nfcapd@huawei.service
    systemctl is-active orbymon-ip-huawei.timer
    systemctl is-active orbymon-flow-rollup-huawei.timer
    df -h /
    sudo mariadb orbymon -e "SELECT MAX(bucket_utc) FROM orby_ip_pairs_minute WHERE source='huawei'; SELECT MAX(bucket_utc) FROM orby_flow_minute WHERE source='huawei';"

O coletor deve reabrir a porta 2056 e arquivos NetFlow novos devem voltar a ser gerados. Apos sua rotacao, as tabelas Fase 2 e Fase 4 voltam a receber dados atuais. Nao existira historico anterior ao reset.

Se o reset falhar entre tabelas, ele pode estar parcialmente aplicado. Verificar a causa e executar novamente.
