# Piloto com limite de 150 GB

O teto de 150 bilhões de bytes corresponde a 139,7 GiB. Com um volume único e reserva de 20%, sobram no máximo 111,8 GiB antes de descontar metadados, blocos reservados, sistema, temporários, backups e picos de escrita. Com volumes separados, calcular a proteção em cada filesystem. Contar os bind mounts uma vez.

## Ensaio local de compressão

MariaDB 11.8.9 isolado, 100 mil linhas sintéticas por tabela, IPv4 e IPv6, com os índices de sql/ip_analytics.sql e sql/bidir.sql. Tabelas novas sem partições, carga por INSERT SELECT em ordem de minuto. Comparação de todas as colunas após ordenar pela chave primária. O tamanho em MiB corresponde ao comprimento do arquivo .ibd, incluindo índices e folga interna. Os dados têm padrões repetitivos e a distribuição do piloto pode diferir.

| Tabela | DYNAMIC | COMPRESSED KEY_BLOCK_SIZE=8 | Linhas iguais |
| --- | ---: | ---: | ---: |
| orby_ip_pairs_minute | 104 | 52 | 100000 |
| orby_flow_minute | 76 | 40 | 100000 |

Em uma rodada os tempos de carga passaram de 1,70 para 4,61 s e de 1,41 para 3,52 s respectivamente. O ensaio de leitura com chDB 4.6.0 usou as definições MergeTree do projeto e as mesmas linhas em lotes de 10000. Os 13 minutos de cada tabela coincidiram. Esta comparação verifica a representação dos dados. A ingestão real usa filas e pode ter atrasos ou reenvios.

## Leitura do piloto

Executar scripts/pilot-storage-parity.py com o Python do ambiente do OrbyFlow e acesso local ao socket MariaDB e à configuração do leitor ClickHouse. A amostra usa três minutos separados do Huawei, há 30 minutos, 6 horas e 24 horas. Cada leitura é limitada a 20000 linhas mais uma sentinela. O teste compara cada tabela com sua correspondente no outro banco. F2 e F4 têm granularidades diferentes.

Uma chave pode receber contribuições de arquivos distintos. O comparador soma contadores por chave e exige igualdade dos atributos, incluindo pool, coordenadas e ASN quando presentes. Linhas integralmente repetidas no ClickHouse pedem revisão mesmo se as somas coincidirem. Não permitem inferir a causa sem conferir a origem dos lotes. A compressão Gzip mede a exportação JSON em memória sem as colunas constantes de origem e minuto. Não estima o espaço de índices ou páginas InnoDB. O inventário A10 mede blocos alocados por hora de arquivo, sem certificar completude dos eventos.

Código 0 indica equivalência da amostra, 2 requer revisão por diferença, repetição ou cobertura incompleta, 1 indica interrupção. Nenhum resultado autoriza por si só exclusão de histórico. Antes de migrar leituras, validar janelas maiores, atraso, falhas de reenvio, relatórios CGNAT, consumidores SOC e restauração. Medir dias completos já compactados e acompanhar a estabilização após os prazos de retenção.

## Revisão de uma divergência

Use até três opções `--utc AAAA-MM-DDTHH:MM` para repetir os mesmos minutos enquanto os dois bancos os retêm. O relatório conta chaves divergentes por campo. Uma chave pode aparecer em vários campos. A categoria arredondamento_6 identifica compatibilidade com a escala das coordenadas DECIMAL do MariaDB, mantendo a diferença visível. Variantes no ClickHouse podem representar contribuições de lotes distintos. A simulação DISTINCT indica quantas chaves perderiam a igualdade dos contadores ao eliminar linhas idênticas. Nenhuma linha é removida.

A opção `--a10-test` lê até 8 MiB descompactados do início de cada arquivo horário gzip de 4, 12 e 24 horas atrás. Compara gzip 1 e 6 e, se instalado, Zstandard 3 e 9. Confere a restauração byte a byte de cada amostra. Compare os tamanhos com gzip 1, usado pelo arquivamento atual. Não representa dias inteiros nem valida o restante do arquivo. A disponibilidade do ensaio A10 é informada separadamente do código de paridade F2/F4.

## Piloto de uma hora do A10

No servidor fb35af2, execute `python3 -IB scripts/pilot-a10-compression.py bench` como root para medir sem instalar. O programa escolhe o primeiro gzip horário de 4 a 24 horas atrás com até 512 MiB. Lê o arquivo inteiro, sem verificar se a coleta cobriu todos os minutos. O tempo e a CPU incluem a leitura e descompressão do original junto com a nova compressão. A verificação posterior compara os bytes descompactados em blocos. Cada saída temporária anônima usa /var/tmp com limite de 768 MiB. A economia usa o tamanho original em disco como referência.

Use `check` para validar a configuração. O modo `apply` inclui o ensaio. Quando Gzip 6 reduz o tamanho frente ao original e ao Gzip 1, a unidade de retenção recebe uma cópia temporária do script em /run via BindReadOnlyPaths. Apenas o nível de gzip para TSVs do NAT muda. Os arquivos .gz existentes continuam legíveis. A retenção continua aplicando a política e o arquivamento já configurados na agenda normal. O piloto não inicia a limpeza. Zstandard é somente uma medição se disponível.

Use `verify` para confirmar a configuração e confira o resultado de orbymon-retention.service após o próximo disparo. Para retirar a configuração, execute `python3 -IB scripts/pilot-a10-compression.py rollback` na mesma cópia. Os arquivos já compactados continuam em gzip. A configuração desaparece ao reiniciar a máquina. Retire o piloto antes de atualizar o script de retenção instalado para evitar que a cópia temporária oculte uma versão mais nova.

Se o ensaio anterior concluiu e a instalação foi interrompida, use `resume --utc AAAAMMDDHH` com a hora do gzip original. Essa opção refaz apenas a medição e a restauração do Gzip 6 e exige economia frente ao arquivo existente. A prévia compara a cópia temporária com o conteúdo visto pelo serviço e usa Bash em modo de verificação de sintaxe. A unidade temporária de retenção invoca o Bash explicitamente. O procedimento mantém o mesmo agendamento e não inicia a limpeza. Se o piloto já estiver presente, confira com `verify` antes de qualquer nova instalação.

## Diagnóstico antes de mudar a gravação

No clone validado do piloto, como root, use `bash scripts/pilot-storage-check.sh --compare`.
Sem a opção, omite as amostras Huawei. Para acompanhar só a margem, execute
`python3 -IB scripts/pilot-storage-review.py --disk-only` em dois horários e divida
a queda da margem em GiB pelo intervalo em dias. O cálculo supõe a política do
piloto, sem crescimento do volume nem alteração da reserva do sistema de arquivos.
Os cenários de 25, 35 e 45 GiB/dia são hipóteses. A previsão SOC termina em
06/01/2027 20h19 UTC. O roteiro não executa a proteção nem a retenção.

O código SOC 2 indica cobertura pendente. O código final 2 indica inventário
incompleto ou amostra que exige revisão, 3 indica pressão de disco, 4 indica
mudança do observador durante o diagnóstico e 124 indica timeout. O comparador
mantém a exigência estrita mesmo com chaves e contadores equivalentes.
Nunca remova contribuições iguais com DISTINCT. Um resultado positivo em
três minutos não comprova a equivalência de todo o histórico ou das consultas.

Na base 5b3770e, 26 arquivos Python mencionam orby_ip_pairs_minute e 16 mencionam
orby_flow_minute. Isso inclui suporte ClickHouse e manutenção. ip_evidence usa
índices de origem e destino e scan_subscribers exige ix_flow_local_time.
orby_traffic_minute aparece em mysql_sink.py, fora de BUCKET_TABLES. O script
deploy/modern-flow/bin/orbyflow-retencao-extra.sh prevê sete dias, mas sua
presença no repositório não garante agendamento. Não executá-lo para diagnóstico.
O inventário pesquisa referências literais em disco, sem resolver sobreposições
de serviços, consultas externas ou SQL construído em tempo de execução. As datas
extremas não demonstram cobertura contínua nem confirmam que a limpeza funciona.

## Compactação de novos lotes de orby_traffic_minute

Piloto exclusivo para o importador Huawei fb35af2. Execute na cópia conferida
com `/opt/orbymon/.venv/bin/python -IB scripts/pilot-traffic-pack.py` e uma ação.

* `check` valida o perfil e testa a restauração em memória de um minuto antigo.
* `apply` cria orby_traffic_pack_v1 e concede INSERT nessa tabela à conta
  orbymon_writer@127.0.0.1. Reserva esse privilégio para o piloto. Publica um
  bind temporário em /run apenas para orbymon-traffic-huawei.service. Aguarda
  até 200 segundos pelo timer normal. Se a confirmação falhar tenta remover
  a sobreposição e o INSERT. Não interrompa o terminal durante essa etapa.
* `verify` confere um lote recente e informa o volume de JSON e zlib. A razão
  entre esses valores não representa a redução física do InnoDB. Use também
  `python3 -IB scripts/pilot-storage-review.py --disk-only` em horários distintos.
* `rollback` retira a sobreposição e revoga o INSERT dedicado. Também deve ser
  usado para finalizar o piloto após reinício ou após sete dias, quando o código
  já volta à escrita original. Mantém a tabela compacta e o histórico.
* `restore` é opcional após rollback. Reaplica até dez arquivos por execução,
  com transação e marca de restauração por arquivo. Exige espaço e o checkpoint
  original, que expira em 16 dias. Respeite a retenção de sete dias do agregado.
  Não restaure sob pressão de disco. Não há expurgo automático da nova tabela.
  Inclua a tabela nos backups e revise sua destinação ao encerrar o piloto.

As consultas diretas a orby_traffic_minute ficam incompletas durante o piloto
e até a restauração ou expiração da janela consultada. Não use se houver
leitores externos que dependam dela. O catálogo em disco não cobre SQL
dinâmico nem painéis externos. F2, F4, nfdump e o observador não são alterados.
O piloto guarda lotes originais, inclusive os campos ausentes, em uma linha
por arquivo no mesmo commit do checkpoint. Nomes de ASN preenchidos e somas
fracionárias permanecem no fluxo original. A falha de compactação provoca
rollback e nova tentativa no formato original. Não remova os checkpoints.

### Cópias de ensaio F2 e F4 em 29/12/2026 UTC

Execute como root com a venv do piloto e Python -IBu scripts/pilot-f2-archive.py.
A sessão MariaDB é somente leitura. O script agrupa dez minutos por bloco.
Cada minuto usa uma transação de leitura repetível. As páginas seguem a
chave primária completa, sem OFFSET. O erro 1969 descarta o minuto parcial
e reduz a página de 1024 para 256 e depois 64 linhas, com duas tentativas
adicionais no máximo. O limite de 20 segundos por consulta continua ativo.
Uma nova execução relê os minutos anteriores e valida os arquivos existentes
antes de publicar novos blocos. Confere o plano inicial antes de ler as linhas.
A F2 valida os limites da partição e recusa fontes adicionais.
Com --f4 o mesmo comando exporta apenas a origem Huawei de orby_flow_minute
no dia indicado, sem pressupor particionamento. O diretório separado
/root/orbyflow-f4-20261229 contém também endereços privados de assinantes.
O teto é individual por cópia e a trava impede rodadas simultâneas. As consultas independentes não formam um snapshot
único. Uma mudança tardia exige nova conferência antes de qualquer decisão.
O cliente limita a duração de cada consulta no servidor a 20 segundos.
A prioridade do cliente não limita o I/O interno do MariaDB.

O diretório /root/orbyflow-f2-20261229 contém IPs e outros dados sensíveis.
Restrinja o acesso e aplique a política de retenção também a essa cópia local.
Não há limpeza automática. O teto dos blocos é 6 GiB, com margem mínima de
10 GiB antes da proteção nos dois volumes a cada bloco. Repetir o comando
relê a origem e confere os blocos existentes sem substituição.

O manifesto gzip registra a contagem e SHA256 de cada JSONL descompactado.
O primeiro registro de cada arquivo contém o DDL, a ordem das colunas e o
início UTC. Os demais são listas de valores, com DATETIME e DECIMAL em texto.
Para ensaio em banco isolado, confira os hashes, use decode (com f4=True para F4) em cada linha
após o cabeçalho e INSERT parametrizado na ordem indicada. Compare todas
as colunas por chave primária. Não execute DDL de arquivo sem revisão.
A cópia não recupera espaço, não substitui backup externo e não autoriza
remover partições ou interromper a escrita.

### Liberação excepcional do histórico F2 de 29/12/2026 UTC

O script pilot-release-f2.py é exclusivo deste piloto. A ação check verifica
a cópia local previamente identificada por hash, lê as 24 colunas da F2 e
confere os contadores ClickHouse contra as entregas V2. A ação
release-20261229 repete os testes e troca p20261229 por uma partição vazia.
As consultas diretas ao MariaDB deixam de ver esse dia. A retenção segue igual.
A troca exige brevemente um bloqueio de metadados na tabela de produção.

O script relê a tabela isolada sob bloqueio exclusivo e compara todos os blocos
com o manifesto antes de remover a reserva. Registros posteriores à troca ficam
na partição ativa. Se houver falha após a troca, preserve orby_hold_f2_20261229
e examine o journal e as duas tabelas antes de tentar qualquer recuperação.
Uma nova execução recusa uma reserva existente. Não force a remoção dela.
A troca inversa requer confirmar que a partição ainda está vazia, que os
limites estão intactos e que a reserva contém o dia original. Após a remoção,
recuperar o histórico requer importar os blocos preservados. A cópia local
não protege contra perda do servidor.

Após uma conferência prévia completa, single-pass-20261229 permite dispensar
a primeira leitura integral do MariaDB. Verifica o arquivo fixado pelo hash,
a estrutura, a presença de registros em cada intervalo de dez minutos e
a cobertura no ClickHouse. Isola o dia antes de comparar as linhas. Se
houver divergência ou interrupção após a troca, as consultas no MariaDB
já terão perdido acesso imediato ao dia, mas os dados continuam na reserva
até a conferência final. Não inicie junto com release-20261229.

## Retenção diária no piloto descartável

Consulte o [procedimento de instalação e os dados descartados](PILOTO_RETENCAO_CURTA.md).
