# Diagnóstico MariaDB SOC — erro 1146 de tabela inexistente

Em 22/12/2026, o servidor `flow` instalou com sucesso a revisão
`1bbc1d0`, mas a execução
`python -m fmn_filters.soc_notification_preview --sync-cases`
retornou `1146: Table 'orbymon.orby_soc_cases' doesn't exist`.

O `update-fleet-safe.sh` aplicava as migrações via
`mariadb orbymon`, que normalmente usa socket Unix, enquanto o
simulador usa `ORBYMON_DB_HOST/PORT/NAME/USER` do
`/etc/orbymon/pipeline.env`. **Podem ser endpoints diferentes.**
Também se pode tratar de privilégios/tabela ausente no endpoint
do pipeline; só o diagnóstico confirma.

## Verificar sem expor credenciais

CLI local:

    mariadb orbymon -e "SELECT @@hostname,@@port,DATABASE(),CURRENT_USER(); SHOW TABLES LIKE 'orby_soc_%';"

Mesma conexão real do pipeline (somente SELECT):

    sudo systemd-run --wait --pipe --collect \
      -p User=orbymon -p Group=orbymon \
      -p WorkingDirectory=/opt/orbymon \
      -p EnvironmentFile=/etc/orbymon/pipeline.env \
      -p Environment=PYTHONPATH=/opt/orbymon/src \
      /opt/orbymon/.venv/bin/python -m fmn_filters.soc_db_verify

Quando o migrador e o pipeline apontam para instâncias diferentes,
**não** rodar `--sync-cases` de novo. Identifique a conexão que deve
receber os dados (a mesma que lê orby_behavior_long_findings), e
aplique `sql/soc_cases.sql` **nesse** banco usando uma conta de
administração autorizada; configure nessa instância os grants
somente para as novas tabelas. Não copie as tabelas de uma instância
para outra sem analisar o histórico. Não compartilhe passwords,
tokens ou `pipeline.env` completo.

## Proteção adicionada
A partir desta correção, a etapa de migração do atualizador valida
**a conexão real do pipeline** com o mesmo usuário do serviço.
Se faltar qualquer uma das três tabelas, não imprime `[OK]`
nem reinicia Admin; a execução retorna erro explícito e não ativa
F4, Telegram, timers ou mitigação.

O código só valida as tabelas. Ele não tenta criar tabelas no host
remoto nem alterar configurações de conexão, pois isso exige
verificação da topologia e privilégios corretos.
