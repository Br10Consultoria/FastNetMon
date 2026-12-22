# SOC: botao Salvar decisao sem persistencia (22/12/2026)

## Sintomas
Caso `187.87.201.139 TCP/3389` ja aparece no painel com status `new`.
Ao alterar para `Em analise` e salvar, ainda aparece como `new`,
sem `reviewed_by` ou linhas em `orby_soc_case_decisions`.

A sincronizacao por `orbymon_writer@127.0.0.1` foi validada,
mas o painel usa a conexao independente `orbymon_admin@127.0.0.1`.
Permissoes de leitura nao comprovam acesso a UPDATE/INSERT. A falha
especifica devera ser confirmada pelo journal ou por `SHOW GRANTS`.

## Diagnostico read-only

    mariadb -e "SHOW GRANTS FOR 'orbymon_admin'@'127.0.0.1';"

    journalctl -u orbymon-admin.service --since "30 minutes ago" -n 100 --no-pager

Nao divulgue senhas, env completos, credenciais ou chaves.

## Recuperar os grants minimos quando a conta admin for essa

    mariadb -e "
    GRANT SELECT, INSERT, UPDATE ON orbymon.orby_soc_cases TO 'orbymon_admin'@'127.0.0.1';
    GRANT SELECT, INSERT ON orbymon.orby_soc_case_observations TO 'orbymon_admin'@'127.0.0.1';
    GRANT SELECT, INSERT ON orbymon.orby_soc_case_decisions TO 'orbymon_admin'@'127.0.0.1';
    "

O codigo de `update-fleet-safe.sh --apply` ja executa esses GRANTs em
instalacoes existentes; `setup-admin.sh` passa a executar tambem
em novas instalacoes. Nenhuma ALTER TABLE, envio, timer ou NAT foi incluido
nesta correcao. As permissoes sao limitadas as tabelas de caso.

## Interface e revalidacao
A secao SOC em `/ataques` agora repete localmente as mensagens
de sucesso/erro classificadas como `soc` e identifica SQL errors
de permissao 1044/1142/1143 e tabela ausente 1146, sem expor
SQL ou credenciais. Acoes permanecem POST+CSRF com transacao e
historico auditavel. O fechamento nunca acontece por
sincronizacao automatica.

Tentar `Em analise` com uma nota de investigacao e depois verificar:

    mariadb orbymon -e "
    SELECT ip,state,review_note,reviewed_by,reviewed_at_utc
    FROM orby_soc_cases WHERE ip='187.87.201.139';
    SELECT old_state,new_state,actor,decided_at_utc
    FROM orby_soc_case_decisions ORDER BY id DESC LIMIT 5;
    "

O esperado e `in_review` e uma transicao `new -> in_review`
**somente depois do operador clicar Salvar decisao**.
