# Homologação do SOC passivo e das permissões do MariaDB

A branch `feat/nfdump-181-compatibility` está em homologação. Mantenha a versão do coletor, o leitor de produção e os links do piloto até concluir a validação integrada. O atualizador de frota exige um checkout limpo da `main` e deve aguardar a integração.

## Diagnóstico local

Quando o código estiver disponível na instalação, use somente o diagnóstico para obter o estado inicial.

```bash
cd /opt/orbymon && sudo bash scripts/orbyflow-doctor.sh
```

O comando lê o MariaDB pelo socket padrão e o ClickHouse local com a conta de leitura. Verifica saúde, regras, filas F2/F4, lotes pendentes, timers, modo de mitigação, versões instaladas, espaço e metadados de backup. Não executa arquivos de configuração, envia alertas, grava resultados no banco ou reinicia serviços.

| Saída | Interpretação |
|---|---|
| 0 | Verificações locais sem ressalvas |
| 1 | Revisar avisos, dependências ausentes ou itens desabilitados |
| 2 | Há item crítico ou não foi possível verificar um componente essencial |

Confira quais módulos são usados pela instalação. O perfil pode dispensar ClickHouse ou determinados binários. A versão instalada em cada caminho não identifica o processo em execução. Contagens no ClickHouse indicam disponibilidade, sem provar continuidade de ingestão. A presença da chave, de um arquivo com extensão `.enc` e da configuração de arquivamento não comprova cópia externa nem restauração. Teste a recuperação em ambiente isolado.

### Conferência do piloto depois da restrição SQL

Numa cópia separada do commit conferido, execute como root `bash scripts/orbyflow-doctor.sh --soc`. O comando lê o estado atual sem iniciar o avaliador, habilitar timers ou enviar mensagens. Mostra as chaves dos avisos de saúde sem os detalhes livres. A idade da ingestão usa segundos desde a época Unix para os campos TIMESTAMP, evitando diferenças de fuso da sessão. A idade geral dos arquivos não garante a cobertura de cada exportador.

Cada regra habilitada aparece em uma categoria. Um erro registrado tem prioridade sobre a idade. Sem erro, a janela pode estar ausente, no futuro, atrasada em mais de dez minutos ou recente. Uma janela ausente indica falta de registro atual no banco. Consulte o estado do timer antes de atribuir a causa. Um timer desabilitado mantém o diagnóstico em revisão.

Confira as opções de envio em `ExecStart`, os complementos locais, a situação do timer de mitigação e as diferenças entre os arquivos instalados e a cópia consultada. A comparação de arquivos em disco não certifica o código em memória. Mantenha o timer de filtros desabilitado durante essa verificação. Uma instalação antiga pode enviar alertas pelo avaliador ou pela análise de ataques e incluir eventos de filtro na mitigação.

#### Agenda e histórico antes da primeira avaliação

O modo `--soc` confere o perfil com produtor às HH:14 UTC e correlação às HH:18 UTC. Compare a saúde gravada com as seis janelas horárias devidas. Na versão `fb35af2` a saúde pode cobrar a hora às HH:11, antes da produção. O diagnóstico da branch aguarda HH:17 e exibe os atrasos gravados em `checked_at` e as horas ausentes. Uma lacuna que persiste após o prazo requer investigação. A cobertura horária não substitui a verificação das correlações de 6h e 24h.

Os arquivos identificados como `fb35af2` correspondem ao conteúdo da versão anterior. A indicação `revisar` inclui arquivos locais diferentes, ausentes ou links. Preserve essas diferenças até revisar a implantação. Mesmo que não haja incidentes abertos, a entrega antiga pode selecionar incidentes encerrados com marca de envio ausente. A contagem é de registros a revisar, sem confirmar entrega nem autorizar reenvio. Não acione a unidade antiga manualmente.

No laboratório descartável, valide a primeira avaliação dos modelos, a repetição sem amostras duplicadas e o limite habitual com histórico sintético. Os testes de integração alteram o banco de testes e nunca devem usar o banco do piloto.

### Primeira rodada no piloto fb35af2

Use apenas no piloto com as 18 regras habilitadas, sem estado ou amostras anteriores nessas regras e sem incidentes abertos. Reserve uma janela sem edições de regras, atualizações de software ou alterações de timers. Confirme que existe backup recuperável. O timer de filtros deve continuar desabilitado, com o serviço parado. O leitor precisa continuar sendo o 1.7.11 em `/usr/local/bin/nfdump`. Execute como root na cópia separada do commit conferido.

```bash
python3 -IB scripts/pilot-soc-passive.py --check &&
python3 -IB scripts/pilot-soc-passive.py --prepare &&
python3 -IB scripts/pilot-soc-passive.py --first-cycle
```

- `--check` verifica a versão instalada, as agendas, a saúde, a ingestão, o modo de mitigação e as tabelas. Não faz alterações.
- `--prepare` grava a cópia de `health.py` em `/run/orbyflow-pilot-soc` e um complemento temporário em `/run/systemd/system/orbymon-health.service.d/99-orbyflow-pilot.conf`. Apenas o serviço de saúde vê o arquivo substituído, por montagem de leitura. O script recarrega as definições do systemd, sem iniciar serviços ou mudar timers. Aguarda até 180 segundos pela execução normal da saúde. Se não confirmar o estado pendente após a instalação do complemento, tenta retirá-lo. A saúde continua avaliando os demais itens e pode emitir seus avisos operacionais normais.
- `--first-cycle` roda uma única tarefa temporária como `orbymon` com o pacote da cópia conferida. Mede cinco minutos completos, com dois arquivos por minuto. Exige cobertura estável, pelo menos uma medição positiva e nenhuma condição atingida. Caso uma regra case, investigue o período antes de prosseguir. Não escolha repetidamente outros horários para obter aprovação. A linha de base habitual precisa de histórico próprio.
- A gravação usa uma transação InnoDB com inserções em `orby_filter_rule_samples` e `orby_filter_rule_state`. Uma nova conexão confere 90 amostras e 18 estados com a mesma janela. Não há limpeza, criação de incidentes, publicação de eventos de ataque, notificação pelos filtros ou ação de mitigação. Em falha durante ou após o commit, confira o banco antes de qualquer nova tentativa.
- Confira `bash scripts/orbyflow-doctor.sh --soc`. A saúde de filtros fica em `unknown` enquanto o timer estiver desligado. Após dez minutos, as janelas podem aparecer atrasadas. A identificação dos módulos em disco ainda mostra `fb35af2`. Esta etapa não instala a avaliação contínua. Ainda é necessário proteger a análise de ataques e a mitigação na instalação antes de autorizar a operação automática.

Para remover o complemento temporário, execute `python3 -IB scripts/pilot-soc-passive.py --rollback` na mesma cópia conferida. As amostras e os estados já confirmados são históricos e ficam preservados. O complemento também desaparece após uma reinicialização. A versão anterior da saúde pode voltar a avisar quando a janela estiver recente ou atrasada. Não habilite o timer antigo.

### Revisão de uma condição durante a primeira rodada

Se a carga inicial parar com “Regra 39 atingiu condição”, mantenha os arquivos, o complemento de saúde, os limites e os timers como estão. Não repita a carga. Na nova cópia conferida, como root, execute apenas a revisão, substituindo 39 pelo ID indicado na interrupção.

```bash
python3 -IB scripts/pilot-soc-passive.py --review-rule 39
```

A revisão consulta o MariaDB em modo de leitura e roda os leitores 1.7.11 e 1.8.1 numa tarefa temporária como `orbymon`. Não aciona a unidade de filtros, não grava amostras nem envia alertas. Para a versão `d3d8097`, que omitia a janela ao interromper, usa o horário de remoção do ZIP em `/run/orbyflow-pilot-soc` e procura o início no journal. Sem início único, considera até 140 segundos antes da remoção, limitados pelo horário do módulo de saúde. O cálculo admite dois segundos de diferença de relógio. O diretório precisa estar preservado desde a tentativa. O resultado é uma reconstrução estimada. Não escolha uma janela posterior se o material original estiver indisponível.

Cada janela tem cinco minutos UTC e fim exclusivo. `casou=1` indica que a condição foi atingida naquele minuto. Compare a maior sequência com os minutos consecutivos exigidos pela regra. A contagem é por regra. O grupo numérico identifica a chave de maior volume na métrica analisada dentro desta execução, sem imprimir o endereço. Se o grupo mudar, não atribua toda a sequência à mesma origem. Mesmo um alarme sustentado exige investigação separada antes de concluir que houve infecção ou identificar um assinante. Divergências entre leitores, cobertura parcial ou ausência da condição deixam a revisão inconclusiva.

Para a expressão padrão Telnet de saída por origem em pps, a revisão compara também os registros dos minutos que atingiram o limite nos dois leitores. O resumo mostra fluxos por porta, destinos distintos e concentração máxima por destino, sem endereços. A conferência exige até 5.000 fluxos por origem e minuto e a mesma contagem de fluxos e pacotes do ranking. A amostragem limita os destinos observados. Um IP compartilhado por CGNAT pode representar vários assinantes.

Para comparar as 18 regras na mesma janela estimada, execute `python3 -IB scripts/pilot-soc-passive.py --review-all`. A revisão exige uma janela única. Compara as medições, chaves de agregação e decisões minuto a minuto, inclusive após uma abertura simulada. Cada limite relativo indisponível representa uma condição sem referência naquele minuto. A equivalência sem fluxo ou sem histórico suficiente não valida o disparo real. A revisão não habilita o timer e não substitui a primeira carga.

Para conferir os limites relativos, execute `python3 -IB scripts/pilot-soc-passive.py --review-relative` na cópia verificada. A revisão usa o perfil atual e os arquivos locais dos minutos anteriores (até 15) ou do mesmo horário (até sete dias anteriores, com dez minutos de margem em cada direção). Cada leitor calcula amostras, limites e decisões de forma independente. Dias com cobertura incompleta são excluídos e o resultado fica parcial mesmo quando o detector já dispõe de uma referência mínima. A revisão não preenche as tabelas de amostras e não habilita serviços.
## Comportamento e alarmes

- O produtor certificado fecha a hora às HH:14 UTC. A correlação de 6h e 24h roda às HH:18 UTC e espera até 30 segundos adicionais pelo registro horário. A saúde verifica a hora às HH:17 e a correlação às HH:21. Lacunas continuam visíveis. O primeiro ciclo completo de 24h exige 24 amostras horárias consecutivas.
- O perfil com `97-certified.conf` agenda TCP em :07 e UDP em :09:35 a cada dez minutos. A saúde começa a cobrar a janela em :09 e :12, respectivamente. Outros perfis preservam a tolerância anterior.
- O instalador prepara os timers de filtros, comportamento e mitigação sem habilitá-los. A atualização preserva o estado dos timers e as unidades locais personalizadas, inclusive máscaras e complementos. Confira a agenda efetiva após o recarregamento do systemd.
- Regras ligadas com timer de filtros explicitamente desabilitado ficam pendentes. Erros de avaliação permanecem visíveis. A avaliação grava resultados locais sem envio. O argumento legado `--telegram-env` isolado não autoriza entrega. Os eventos de filtro ficam fora do envio indireto da análise de ataques e da seleção para mitigação.
- Apenas uma execução explícita de `fmn_filters.filter_rules` com `--notify-only` e `--telegram-env` faz a entrega dos filtros. Não agende durante a homologação. O envio usa bloqueio no banco, regras habilitadas, atividade ou encerramento nos últimos dez minutos e limite de dez mensagens. Confira a fila e os destinatários antes de autorizar. Uma interrupção entre a aceitação externa e o registro local ainda pode ocasionar repetição. Os demais canais e detectores mantêm suas configurações.

## Piloto da correlação com produtor às HH:14 UTC

Execute o script do commit verificado em uma cópia separada da instalação. O piloto mantém o checkout de produção em `/opt/orbymon`. Não execute o atualizador da frota para testar este horário.

- `sudo python3 -IB scripts/pilot-behavior-timer.py --check` consulta a conexão do pipeline em transação somente leitura, mostra os últimos resultados gravados e simula a correlação até o último snapshot existente. Se a hora esperada ainda não fechou, aguarde o produtor e confira novamente após HH:18.
- `sudo python3 -IB scripts/pilot-behavior-timer.py --apply` faz a verificação antes da troca. Exige o produtor certificado, o timer padrão habilitado e ativo, a hora esperada presente, 6/6 completas e 24h completas ou em aquecimento. Preserva máscaras, agendas personalizadas e complementos locais do timer de correlação. Salva a unidade original em `/root/orbyflow-behavior-long-1340.timer.bak`, substitui apenas o arquivo desse timer, recarrega as unidades e reinicia apenas `orbymon-behavior-long.timer`. Com `Persistent=true`, o systemd pode disparar a correlação pendente logo ao rearmar o timer. O serviço existente grava seus resultados normalmente.
- Confira novamente com `--check` depois da próxima execução das HH:18 UTC. Confirme uma linha **gravada** com 6/6 e horário de verificação posterior ao produtor. O resultado com `dry_run=True` por si só não confirma a execução automática. A janela de 24h precisa de 24 snapshots horários contínuos sob a mesma política. A troca não preenche lacunas antigas.
- `sudo python3 -IB scripts/pilot-behavior-timer.py --rollback` restaura a agenda original a partir da cópia validada. Não exige banco disponível e preserva os dados. Em falha na aplicação, o script tenta restaurar a unidade anterior e informa se conseguiu confirmar a reversão.

## Piloto de acesso do Grafana

Use uma cópia separada do commit verificado. A verificação abaixo usa o Python da instalação, o socket local do MariaDB como root e a credencial de `/etc/orbymon/grafana.env` para testar uma conexão nova como `orbymon_grafana@127.0.0.1` na porta 3306.

```bash
sudo /opt/orbymon/.venv/bin/python -IB scripts/pilot-grafana-access.py --check
```

A simulação confere os privilégios, procura referências nos arquivos JSON de `/var/lib/grafana/dashboards/orbymon` e testa leitura com `LIMIT 0`. Não altera dados nem permissões. O acesso geral ainda permite consultar tabelas administrativas antes da restrição. Confira também consultas dinâmicas e painéis personalizados salvos na interface. A análise dos arquivos não cobre esses casos nem executa as consultas dos painéis.

O painel Huawei `orbyflow-portas-scans.json` é gerado na instalação. Mesmo com o ClickHouse ativo, os achados e a cobertura TCP/UDP usam o MariaDB. O catálogo inclui apenas SELECT para `orby_scan_findings`, `orby_scan_windows`, `orby_udp_findings` e `orby_udp_windows` quando essas tabelas existem. A verificação mostra as referências por arquivo e interrompe a migração se faltar uma dessas dependências ou se um objeto do banco estiver fora do plano. Revise o arquivo indicado antes de prosseguir. Uma referência em texto no JSON também pode gerar um aviso. Nunca conceda privilégios automaticamente com base nos arquivos.

Após validar o plano, os painéis e o backup, em janela de manutenção, a opção `--apply` substitui apenas o SELECT geral do Grafana por acessos individuais. Preserva os acessos diretos anteriores. Não combine com o atualizador da frota ou outras alterações de privilégios. O script testa a leitura em uma nova conexão e exige a recusa de acesso a usuários, auditoria e falhas de login. Nenhum serviço é reiniciado. Renove as conexões antigas em janela de manutenção e valide os painéis com dados recentes.

Antes da primeira alteração o script grava o SQL de reversão com modo 0600. Para desfazer uma migração concluída, confira o conteúdo e use como root `mariadb --protocol=socket orbymon < /root/orbyflow-grafana-EXEMPLO/restore.sql`, substituindo o caminho pelo exibido. Isso devolve o SELECT geral. Em falha parcial o script tenta restaurar e conferir os privilégios originais. Se a reversão não for confirmada, compare o estado atual com o arquivo antes de executar qualquer instrução, pois o MariaDB confirma cada alteração separadamente.

## Piloto da conta do painel administrativo

Confirme o funcionamento do Grafana com conexões renovadas e dados recentes. Guarde o arquivo de reversão do Grafana separado dos backups do painel. Execute o diagnóstico como root na cópia verificada do repositório.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-admin-access.py --check
```

O modo `--check` abre duas transações somente leitura no MariaDB local, uma por socket para conferir metadados e outra como `orbymon_admin@127.0.0.1` usando a configuração do instalador em `/etc/orbymon/admin.env`. Confere a identidade da conexão, verifica os privilégios de escrita das tabelas de usuários, falhas de login e auditoria e testa leituras com `LIMIT 0`. As tabelas privadas de CGNAT e NETMAP previstas são verificadas quando presentes e ficam fora do plano de alteração de `orbymon.*`. Zero objetos privados significa que nenhuma das três tabelas previstas foi encontrada. Valide a configuração separadamente se a instalação usa esse módulo.

Revise os objetos que perderiam leitura geral com atenção às integrações locais. O diagnóstico não grava dados, não envia notificações e não valida o fluxo completo de login e 2FA. Não compartilhe arquivos de credenciais, códigos de autenticação ou cookies.

### Aplicação e reversão da conta administrativa

Use uma janela de manutenção com backup recuperável, sessão SSH de root aberta e sem alterações concorrentes de permissões, esquema ou versão. Confirme que o painel funciona antes da mudança. O piloto admite como exclusões os oito objetos internos de histórico comportamental, estado de regras, filas F2/F4 e controle de notificações. Interrompa se algum consumidor local usar a conta administrativa para esses objetos. Não execute o atualizador de frota nesta etapa.

No piloto com 61 leituras previstas, 18 diretas e 43 a acrescentar, execute o bloco abaixo após revisar o diagnóstico. A quantidade de concessões precisa coincidir com o plano aprovado.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-admin-access.py --apply --expect-grants 43 &&
  /opt/orbymon/.venv/bin/python -IB scripts/pilot-admin-access.py --check
```

O script salva as instruções inversas em arquivo 0600 no diretório exclusivo informado. Confirma os SELECT individuais antes da revogação geral e confere o estado final em conexão nova. Não reinicia serviços. Verifique 61 leituras diretas, ausência do SELECT geral e oito recusas. Em outra sessão do navegador valide login com 2FA, registro de auditoria, SOC, histórico e consultas CGNAT disponíveis.

Em falha durante a troca, o script tenta restaurar as permissões originais. Se a restauração não for confirmada, compare os privilégios atuais com as instruções inversas antes de prosseguir. Para desfazer uma **migração concluída**, revise o arquivo desta execução e use como root `mariadb --protocol=socket orbymon < /root/orbyflow-admin-sql-EXEMPLO/restore.sql` com o caminho real. Isso devolve a leitura geral anterior. Repita `--check` e confira o painel. O arquivo do Grafana é independente.

## Diagnóstico do pipeline no piloto

Como root, na cópia separada do commit verificado, execute apenas a simulação.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-pipeline-access.py --check
```

O diagnóstico usa o socket local para ler metadados e abre uma conexão TCP nova com a conta de `/etc/orbymon/pipeline.env` em `127.0.0.1:3306`. Confere a instância, as leituras atuais com `LIMIT 0` e os direitos previstos pelo plano de `db-access.py` após retirar o acesso geral. Ambos os acessos usam transações somente leitura. Para a conta padrão, a verificação também compara o perfil exato do piloto antes ou depois da migração.

Compare os totais com o inventário local. Revise qualquer interrupção antes de prosseguir. Os nomes indicados para revisão são dependências a investigar e não autorizam concessões automáticas. A conferência de escrita usa apenas metadados dos módulos conhecidos, incluindo filas F2/F4, detectores, retenção e tabelas privadas presentes. A simulação preserva os direitos diretos existentes. Valide separadamente permissões adicionais, módulos personalizados e o funcionamento real da ingestão, das filas, do SOC e do CGNAT numa cópia isolada.

### Restrição exclusiva do pipeline do piloto

Use uma janela de manutenção sem alterações concorrentes de privilégios. Confirme o backup recuperável e a ingestão antes da mudança. Este procedimento é específico para `orbymon_writer@127.0.0.1` no piloto com 69 objetos principais e uma tabela privada de evidências. O perfil inclui os direitos diretos dos instaladores de linha de base, alarmes, reputação e ameaças. Qualquer diferença nas tabelas ou nos direitos interrompe o processo. Compare as dependências locais sem ajustar permissões apenas para igualar os totais.

Após revisar a simulação de 18 concessões e uma revogação geral, execute na mesma cópia verificada como root.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-pipeline-access.py --apply --expect-grants 18 &&
  /opt/orbymon/.venv/bin/python -IB scripts/pilot-pipeline-access.py --check
```

O script grava o SQL inverso em arquivo 0600. Confirma as concessões individuais antes de revogar SELECT, INSERT e UPDATE gerais. Em conexão nova, valida 63 leituras principais, uma privada e seis negativas administrativas. Os metadados finais devem indicar INSERT em 54 objetos, UPDATE em 53 e DELETE em 37. Não há novos DELETE. O script preserva os acessos privados e não reinicia serviços. Sessões antigas podem manter direitos até a reconexão.

Após um ciclo de coleta, confira o avanço de `ingested_at` nas duas tabelas de ingestão, as filas F2/F4, a saúde dos detectores e os erros de autorização no diário. Não reenvie eventos para testar. A confirmação de metadados não garante a execução dos módulos.

Em falha parcial, o programa tenta restaurar primeiro os direitos gerais e depois desfazer apenas as concessões novas já iniciadas. Se houver interrupção ou reversão não confirmada, confira o estado atual antes de agir. Para desfazer **somente uma migração concluída**, revise o arquivo indicado na execução e use `mariadb --protocol=socket orbymon < /root/orbyflow-pipeline-sql-EXEMPLO/restore.sql` com o caminho real. Isso devolve os acessos gerais anteriores. Repita o diagnóstico e confira a ingestão.

## MariaDB e reversão

Novas instalações concedem privilégios por tabela. Para instalações existentes, revise primeiro o plano com o nome efetivo de `ORBYMON_DB_USER`. O padrão é `orbymon_writer`.

```bash
cd /opt/orbymon && sudo python3 scripts/db-access.py --writer orbymon_writer
```

Sem parâmetros de alteração o comando imprime apenas o SQL planejado. A migração cobre as contas locais em `127.0.0.1` do pipeline, do painel e do Grafana. Substitui os direitos gerais de leitura e, no pipeline, de inserção e atualização. Mantém privilégios diretos preexistentes. Revise separadamente contas de outros hosts, papéis, privilégios globais, permissões diretas adicionais e painéis personalizados. A opção `--prepare` destina-se ao provisionamento e pode adicionar acessos.

Após aprovação e integração na `main`, valide primeiro numa cópia do piloto. Use a versão nova de `scripts/update-fleet-safe.sh`. O padrão preserva as permissões gerais. Apenas `--apply --restrict-db` solicita a restrição no atualizador. O processo pode reiniciar o painel ativo. As concessões por tabela precedem as revogações gerais. O SQL inverso é salvo com modo 0600 em `restore-db-access.sql` dentro do diretório de backup da atualização.

1. Guarde o commit anterior, o diretório do backup e um backup recuperável antes da atualização. Valide login e 2FA, Grafana, SOC, CGNAT, ingestão, saúde e permissões das três contas.
2. Para desfazer uma migração de privilégios concluída, revise o SQL e execute como root `mariadb orbymon < /caminho/do/backup/restore-db-access.sql`. Ele restaura os acessos anteriores, inclusive os amplos. Em caso de erro parcial, compare o plano com os direitos atuais antes de aplicar as instruções inversas. O MariaDB confirma cada alteração de privilégio individualmente.
3. Para reverter as unidades substituídas, restaure apenas as cópias arquivadas de `orbymon-behavior-long.timer` e `orbymon-filter-rules.service` em `/etc/systemd/system/` e recarregue o systemd. Revise o estado dos filtros antes de retornar ao código anterior, que podia enviar Telegram. A reversão de privilégios não reverte código, unidades ou dados.
4. Mantenha a replicação suspensa até validar uma instalação limpa, a atualização e a reversão na versão do piloto, os painéis, uma restauração isolada e pelo menos um ciclo completo de 24h. Não rode a suíte com `ORBYMON_TEST_DB=1` em produção. Ela altera dados e recria bancos de teste.

### Observação contínua temporária do piloto

Após as comparações da janela inicial, use `python3 -IB scripts/pilot-soc-passive.py --observe` como root na cópia verificada. Requer systemd com LoadCredential. O comando verifica o perfil e inicia uma unidade transitória como orbymon por até oito dias. O ZIP compactado é entregue pelo systemd e a origem temporária é removida. Não habilite o timer antigo. Não repita a carga inicial.

A cada minuto o observador abre uma transação de leitura para conferir as regras, fecha a conexão e mede dois arquivos de 30 segundos nos dois leitores. A primeira janela começa três minutos antes do minuto UTC atual. Interrompe em caso de lacuna, alteração do perfil, divergência ou falha de execução. Não grava amostras, incidentes ou filas. A saúde de produção pode continuar em unknown. As sequências indicam apenas o momento de atingir a duração exigida e não reproduzem o ciclo de notificação.

Confira a primeira linha SOC e a continuidade pelo journal. Os números em sem_limite indicam condições sem referência utilizável. Para a regra de sete dias, cada minuto tem até 147 amostras históricas (21 por dia). O mínimo de 40 pode ser alcançado com dois dias completos se a média for positiva. Para cobertura completa aguarde sete dias e a margem de dez minutos. A contagem considera o tempo do observador, sem importar os arquivos antigos.

```bash
systemctl is-active orbyflow-soc-observer.service
journalctl -b -u orbyflow-soc-observer.service --grep='^SOC ' -n 5 --no-pager -o cat
```

Para interromper antes do prazo, execute `systemctl stop orbyflow-soc-observer.service`. A memória é descartada ao encerrar ou reiniciar a máquina. O journal conserva os resumos conforme a retenção local. A preparação temporária de saúde é independente. Antes de qualquer ativação permanente, encerre o observador e confira se o serviço de filtros permanece inativo.
