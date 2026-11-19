# Alerta de armazenamento do OrbyFlow independente do MariaDB

Em servidores que armazenam NetFlow, logs NAT A10 e rollups MariaDB, um disco cheio pode impedir o MariaDB
de gravar a tabela de saude. O novo orbymon-disk-watch.timer monitora o filesystem pelo sistema operacional
sem depender de MariaDB nem de ClickHouse.

O estado fica em /run/orbymon-disk-watch/state.json (tmpfs), com RuntimeDirectoryPreserve=yes.
Mesmo com a particao / em 100%, o alerta pode chegar se houver rede, token/chat Telegram valido e
espaco em /run.

## Limites e politica

- Aviso de atencao: 85% ocupado, confirmado em duas verificacoes.
- Critico: 93% ocupado, notifica imediatamente.
- Lembrete de nivel critico: a cada duas horas.
- Recuperacao: duas verificacoes consecutivas em estado normal.
- Falha de envio: tenta outra vez, sem registrar como entregue.
- Paths em um unico filesystem sao contados uma vez (/, /var/lib/orbymon, /var/log/orbymon, /var/lib/mysql).
- A pagina Saude continua registrando o status do disco; o Telegram e enviado pelo timer independente
  quando ativo, sem duplicar notificacoes.

## Instalar em um servidor existente

    cd /opt/orbymon
    git pull --ff-only origin main
    sudo bash scripts/setup-disk-watch.sh
    systemctl is-active orbymon-disk-watch.timer
    sudo journalctl -u orbymon-disk-watch.service -n 40 --no-pager

Verificar limites sem envio:

    sudo -u orbymon env PYTHONPATH=/opt/orbymon/src /opt/orbymon/.venv/bin/python -m fmn_filters.disk_watch --check

Enviar uma mensagem de teste (sem alterar o estado dos alertas):

    sudo -u orbymon env PYTHONPATH=/opt/orbymon/src /opt/orbymon/.venv/bin/python -m fmn_filters.disk_watch --test

Configure Telegram no painel OrbyFlow > Telegram. Nao compartilhe token, chat IDs privados ou credenciais.

## Quando o disco lota

1. Nao apagar arquivos internos de /var/lib/mysql, ClickHouse ou Grafana.
2. Identificar o que ocupa /var/log e guardar amostra dos logs antes de truncar.
3. Checar timers de importacao, F4 e retencao, e verificar se MAX(bucket_utc) esta atual.
4. O reinicio do Grafana nao recria automaticamente periodos de coleta perdidos.
5. A retencao de arquivos NAT/NetFlow nao substitui a politica de limpeza de tabelas MariaDB.

O watchdog envia alertas, mas nao remove arquivos automaticamente.
