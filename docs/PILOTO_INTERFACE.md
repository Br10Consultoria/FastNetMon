# Homologação da interface no piloto fb35af2

Use uma cópia limpa da branch de homologação, com histórico que inclua
fb35af2 e 4b10611. Guarde o diretório como root. Salve os formulários em
edição antes de aplicar ou reverter. Cada operação reinicia o Admin.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui.py check
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui.py apply
```

O script exige o observador ativo e compara os arquivos da base com o disco.
Monta um pacote somente leitura no espaço de nomes do Admin. O complemento
95-orbyflow-ui.conf permanece após reinicialização. A instalação em
/opt/orbymon continua na versão anterior para os demais serviços.
Os arquivos de painéis existentes são atualizados preservando fontes,
bordas e links. O Grafana normalmente relê os arquivos em 30 segundos.

1. Confira login e 2FA. Em /trafego-portas selecione o tipo e a família de
   origem e destino. Compare os CSVs de IPs com as evidências da mesma janela.
2. Em /ataques confira a seleção padrão e depois Capacidade NAT. Os critérios
   combinados dependem de eventos com matched_limits. O detector antigo
   continua ativo, sem reconstrução de eventos, mudanças no Telegram ou nas
   rotinas semanais.
3. Em Portas, scans e investigação confira os seis painéis de tráfego.
   Os sete painéis de detecção e cobertura mantêm seus filtros anteriores.
4. Confirme a continuidade dos ciclos no journal de orbyflow-soc-observer.

## Reversão

Antes da atualização geral, execute na mesma cópia como root

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui.py rollback
```

A reversão remove o complemento e recupera os JSONs anteriores.
Arquivos editados depois da publicação precisam de conferência manual.
Guarde /root/orbyflow-ui-4b10611-backup e /opt/orbyflow-ui-4b10611
para inspeção. A publicação é de uso único. Em caso de erro confira a saída,
o login e o estado do Admin antes de novas intervenções.

## Segunda etapa do piloto 3f061cf

Execute na cópia da revisão com ao menos 40 commits de histórico.
O observador deve continuar ativo. Use a referência Huawei declarada
pelo operador apenas quando conhecida. Sem a opção, o Admin usa
ORBYMON_SAMPLING_HUAWEI se disponível ou informa a ausência do fator.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui-review.py check --sampling 1024
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui-review.py apply --sampling 1024
```

A referência é informativa e não mede o fator de cada exportador.
O nfdump e os contadores continuam intactos. A troca reinicia somente
o Admin e persiste após reinicialização. O pacote antigo fica preservado.
A reversão desta etapa volta à primeira interface. Execute antes da
reversão da primeira etapa ou da atualização geral.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui-review.py rollback
```

Confira as ocorrências C2, a taxa ausente e o CSV com horários UTC.
Os níveis representam evidências disponíveis para revisão humana.
A navegação entre páginas de portas refaz a consulta e mantém os filtros.
O histórico de sete dias de CGNAT exige autorização NAT e 2FA.
Um endereço de origem fora dos prefixos monitorados não pode aparecer
na consulta de saída. A interface não amplia esses prefixos nem associa
um assinante automaticamente.

## Central por IP sobre a revisão 018eca0

Esta etapa exige os dois pacotes anteriores preservados, a referência
Huawei 1024 e o observador em execução. Use um clone limpo com histórico
de pelo menos 60 commits. Execute como root no piloto.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-center.py check
/opt/orbymon/.venv/bin/python -IB scripts/pilot-center.py apply
```

A publicação monta c6aba1e apenas no Admin. Verifica a identidade do
observador antes e depois, o login e o redirecionamento das rotas sem sessão.
Salve os formulários antes do reinício breve. Reabra os detalhes antigos de
pool pela lista de ocorrências para obter a referência do evento.

Confira as exportações em Investigação → Central por IP. A versão de
atendimento reúne taxas da borda sem IPs ou dados de terceiros identificados.
Valide a titularidade antes de entregar um resumo. O relatório SOC é interno.
O simulador aplica E, OU e NÃO em eventos gravados, até 1.000 por consulta.
O teste não reproduz a coleta nem comprova infecção. O CSV de eventos respeita
a seleção atual, com no máximo 4.999 eventos para evitar exportação truncada.
A coluna de IP interno de pool exige a permissão NAT do painel.

### Acompanhamento e reversão

```bash
python3 -IB scripts/pilot-observation-report.py --invocation ID_DA_EXECUCAO
```

Retorno 2 indica acompanhamento pendente, 1 exige verificar o journal e 0
indica os 11.520 ciclos presentes com cobertura completa observada e limites
disponíveis no fim. Retenção insuficiente do journal impede comprovar a série.
Preserve os registros durante oito dias. Não reinicie o observador.

Para voltar à revisão 018eca0 execute na mesma cópia

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-center.py rollback
```

O backup fica em /root/orbyflow-ui-c6aba1e-backup. Cada etapa é de uso único.
Para remover todo o piloto, reverta em ordem inversa (Central, revisão, primeira
interface). A atualização geral e a instalação ficam bloqueadas durante o piloto.
O atualizador da frota aceita --expected=SHA para conferir a main aprovada e
preserva uma cópia do código anterior e somas de verificação no backup privado.
Isso não automatiza reversão de migrações SQL. Antes de replicar, validar em
máquina isolada instalação limpa, migração, restauração, políticas de acesso,
paridade de relatórios, alertas e rollback. Revisar os resultados antes do merge.
