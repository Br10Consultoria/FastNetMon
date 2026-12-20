# OrbyFlow SOC — filtros combinados e alertas de maior confiabilidade

## Escopo da primeira entrega (20/12/2026)

Referências funcionais: RR Flow (documentação pública de Painéis, Filtros Manuais,
Mitigação e Ferramentas). Esta entrega é uma **implementação própria**, não importa
código de terceiros e não reivindica paridade completa com o RR Flow.

### Implementado nesta branch

1. **Telegram > C2**: coincidências de IOC do detector de reputação
   (`detection=c2` ou regra `C2/botnet:`) ficam **silenciadas por padrão**.
   `ORBYMON_NOTIFY_C2_EVENTS=1` reativa o envio explícito. O evento original
   segue em `orby_attack_events`, com acesso pelo painel/investigação.
   Ao desabilitar, não enviamos abertura, lembrete ou encerramento posterior do
   incidente antigo. Eventos pendentes são marcados como tratados para não haver
   avalanche retroativa quando a opção for reativada.
2. **Telegram > C2/NETMAP**: continua opt-in separado, governado por
   `ORBYMON_NOTIFY_C2_NETMAP`. Para receber apenas ataques por Telegram,
   manter **as duas caixas C2 desmarcadas**, e desabilitar notificações de
   reputação se configuradas na página C2 e botnets.
3. **Análise > Construtor**: compõe expressão nfdump com escopo (recebido,
   originado, pool, pré-NAT), IP/CIDR de origem e destino, protocolo, lista de
   portas (0–65535), flags TCP, ASN origem/destino, tipo/código ICMP,
   interfaces por ifIndex, duração em ms e limiares de bytes/pacotes por
   **registro de fluxo** (não por taxa total). O operador monta campos com E, combina
   blocos adicionais por E/OU e pode negar o bloco com NÃO.
4. O filtro resultante é exibido no campo manual para revisão. Não roda
   automaticamente ao clicar em **Adicionar critérios ao filtro**.
   Pode ser executado, salvo ou convertido em **Alarme** usando o atalho da
   lista de filtros salvos (página Alarmes já existente).
5. Toda consulta continua sujeita aos limites existentes do nfdump
   (tempo, tamanho, retenção, autenticação, auditoria). Sem execução shell
   ou mudanças em roteadores, BGP, firewall ou CGNAT.

### Consulta rápida por IP e período (nova)

- Menu admin `Investigação → Consultas rápidas`, rota `/analise/rapida`.
- 12 modelos em memória, disponíveis mesmo se o banco de filtros salvos
  ainda não tiver sido atualizado: origens/destinos, scans SSH/Telnet,
  TCP/9200, portas de administração, SMTP, SYN, reflexão UDP, ICMP e UDP saída.
- Também lista os modelos de `orby_saved_filters` (inclusive filtros
  personalizados já cadastrados pelo usuário).
- Com modelo selecionado, requer apenas **IP IPv4/IPv6 e intervalo**.
  Opções avançadas: fuso, intervalo UTC exato, lado do IP em modelos sem
  marcador, modo de agregação e até 500 linhas.
- Modelos podem salvar o parâmetro literal `{ip}`. A substituição utiliza
  `ipaddress.ip_address` e ocorre antes da expansão nfdump, sem shell.
  Modelos sem esse parâmetro mantêm sua expressão original e recebem um
  filtro de IP por `AND`.
- Botão **Salvar favorito reutilizável** grava o modelo (não fixa o IP).
- Botão **Exportar CSV** reexecuta a consulta sob os mesmos limites,
  com CSV injection protegida e no máximo 500 linhas.
- Resultado inclui gráficos do nfdump, tabela, etiquetas de escopo e
  atalhos para histórico, evidências IP (24h) e RDAP.
- Tempo e origem da consulta registrados na auditoria. Controle de sessão,
  2FA e CSRF existentes seguem em vigor.

**Acesso no Grafana:** a tela `00 — Central OrbyFlow` é apenas um
catálogo de dashboards Grafana; não é o painel administrativo.
O catálogo agora aceita `--admin-url` para inserir links HTTPS reais,
não inventados, para `/analise/rapida` e `/analise` no admin:

```bash
cd /opt/orbymon
sudo bash scripts/setup-dashboard-catalog.sh --admin-url https://ENDERECO_REAL_DO_ADMIN:8443
```

O endereço deve ser o HTTPS interno/external já acessível com login/2FA.
A configuração persiste em `/etc/orbymon/dashboard-admin-url`; não abre
firewall nem faz proxy, e os links só aparecerão após o deployment
da branch e execução do catálogo. O catálogo sem URL exibe instrução
textual para acessar o admin.

**Cautela:** consultas rápidas não são monitoramento contínuo nem
alertas de ataque; são investigações sob demanda. Modelos padrão só
selecionam tráfego, não inferem ataque pelo contato.

### Diferenças RR Flow e próximos incrementos sem mitigação

| Recurso | Disponibilidade no OrbyFlow | Próxima ação |
| --- | --- | --- |
| Filtros prontos por IP/tempo | Implementado na branch | Homologar |
| Filtros E/OU/NÃO, ASN, ICMP, portas, ifIndex | Implementado na branch | Validar com nfdump da rede |
| Filtros salvos e favoritos | Existente + parametrização na branch | Homologar |
| Exportação de resultados | Existente em Portas + nova CSV rápida | Homologar |
| Detector TCP/UDP e janelas | Existentes, instalados no servidor | Validar dashboards |
| Análise comportamental 1h / 6h / 24h | Código existente, ativação parcial | Calibrar sem alertar por ruído |
| Ferramentas Ping/Trace/DNS/RDAP/ASN | Existentes | Integrar mais atalhos |
| Grupos favoritos (ASN/CDN) | Cadastro ASN/CDN existente | Conectar diretamente à análise rápida |
| Comparação DNS entre resolvedores | Pendente | Projetar testes limitados |
| IRR / Looking Glass por roteador | Pendente | Criar fonte confiável somente leitura |
| Scanner de portas | Pendente | Restringir a alvos autorizados e quotas |
| Painéis pessoais de gráficos/tabelas | Pendente | Persistência e permissões próprias |
| Correlação de scans com assinantes | Candidatos em scans horizontais com porta preservada na branch | Desambiguar NAT com porta pública/hora exatas |
| Ranking completo de flag/país/sub-redes | Parcial | Expandir análise do resultado bruto |
| Mitigação | **Excluída por solicitação** | Nenhuma alteração |

### Investigação passiva por candidatos de assinante CGNAT (etapa adicional)

`Central de investigação → abrir achado TCP/UDP` (admin). Na ocorrência
selecionada, a tela mostra uma seção **Correlação de varreduras por IP
privado (Huawei + A10)** que considera até **3 janelas recentes** do
achado horizontal de saída e no máximo **50 destinos** por janela
armazenados na evidência. Cada consulta é limitada a 2 segundos, em
índice `ix_flow_local_time`, e retorna no máximo 30 candidatos.
A fonte é `orby_flow_minute`, na qual `subscriber_ip` foi previamente
resolvido pela tabela de eventos do A10 no processo de ingestão.

**Requisitos explícitos antes de mostrar candidatos**:
- IP público deve estar em `cgnat_pools` no perfil ativo.
- O achado deve ter sentido `out` e tipo `horizontal`.
- A **porta remota de destino** precisa estar preservada pelo
  `keep_ports`. Para a amostra TCP/9200 de `45.238.171.120`,
  como o rollup a transformou em zero, a função mostra
  `port_collapsed` e **nenhuma atribuição**.
- Para TCP/22 e /23 preservadas, cruza apenas IP público, protocolo,
  porta, intervalo do achado e destinos observados no JSON.
- `subscriber_ip` vazio é contabilizado separadamente como não resolvido.
  Registros com erro ou limite retornam estado incompleto; resultado vazio
  não prova ausência de tráfego.
- Atribuição é **candidata** e nunca inequívoca sem fluxo original e
  IP:porta pública + instante + histórico NAT. Nenhuma mudança em
  detectores, pools, retenção, notificações ou mitigação.

O objetivo não é reprocessar todos os fluxos, mas conectar a UI de scans
às evidências que já existem com custo limitado.

Teste:
```bash
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -p 'test_scan_subscribers.py' -v
```

### Classificação de IP protegido não confirma dedicado

O escopo existente `dedicated` continua válido para processamento e consultas
atuais, para não reclassificar retroativamente arquivos ou interromper o F4.
A classificação agora expõe também sua **origem**, sem modificar o detector:

- `explicit_dedicated`: consta em `dedicated_public_cidrs`.
- `cgnat_pool`: consta em `cgnat_pools`.
- `protected_fallback`: está apenas no prefixo protegido, sem papel
  explícito; **não é prova** de IP dedicado nem de titular.
- `infrastructure`, `cgnat_private`, `ipv6_protected`, `external`:
  demais origens operacionais.

O resultado de Análise avançada e a tela Investigar passam a avisar sobre
`protected_fallback`. O exemplo observado `45.238.171.3` é fallback do
`45.238.170.0/23`; `45.238.171.120` é NAT-POOL-09 com até 32 usuários/IP.
Antes de associar ataques por IP público ao cliente, confirme o tipo de
endereço no BNG/A10/IPAM. Não alterar automaticamente os pools de produção.

A porta TCP/9200 observada em `orby_scan_findings` pode ser convertida
em 0 no `orby_flow_minute`, conforme `keep_ports`. Isso **não** significa
que o receptor NAT perdeu a correlação de IP privado. Para investigar
especificamente TCP/9200 passado, use o nfcapd bruto (porta pública de
origem + timestamp + protocolo) e a consulta A10. Não aumentar
`keep_ports.below` até 9201: isso multiplicaria a cardinalidade do rollup.
Avaliar futuramente uma pequena lista `keep_ports.extra` para portas de
risco, com simulação de aumento de linhas e retenção.

### Correção do painel Portas, scans e investigação (erro 1146)

O dashboard tinha consultas a `orby_scan_findings` e `orby_udp_findings`
sem garantir a presença das tabelas no MariaDB. O provisionador agora
aplica `scan_watch.sql` e `udp_watch.sql` (CREATE TABLE IF NOT EXISTS)
ANTES de publicar o dashboard. Não habilita timers automaticamente.
`setup-port-investigation.sh` assegura também o esquema TCP.

O painel passa a oferecer filtros sobre os achados por sentido, protocolo,
origem, destino, porta e interface por ifIndex. Para destino/porta/interface, usa `detail.evidence`
(até 50 exemplos por achado); por isso filtragem por evidência **não
prova ausência** de correspondências fora da amostra armazenada. Filtros
de grupo de rede do rollup não são aplicados às tabelas agregadas
de achados, pois isso exigiria recalcular os grupos. As janelas dos
detectores TCP/UDP aparecem em seções próprias para separar **sem
sinais observados** de **detector sem janela processada**.

Comandos de diagnóstico sem alterações, no servidor após implantar:

```bash
sudo bash scripts/setup-attack-observation.sh --check
```

Instalação coordenada (somente depois da homologação e revisão de impacto):

```bash
sudo bash scripts/setup-attack-observation.sh --install
```

Esse instalador chama os scripts TCP/UDP e de operação passiva existentes.
Os timers das análises de comportamento 1h e 6/24h ficam desativados para
calibração. Nenhuma mitigação, BGP, firewall, Huawei ou A10 são alterados.

### Limitação importante da prova de ataque

Correspondência com lista de IPs C2, sozinha, é inteligência de ameaça.
Não há base técnica para classificá-la como ataque confirmado. Mesmo uma
regra de taxa de tráfego não certifica ataque: requer contexto do serviço,
janela temporal, baseline, direção, volume, dispersão de origem e validação
operacional. Um único fluxo NetStream amostrado não define intensidade.

Use a página Alarmes para regras conservadoras e validadas na sua rede:
filtro específico + Mbps ou pps acima do normal + minutos consecutivos.
Não reutilize limiares de referência sem testar com os dados reais.

### Correlação IP privado / CGNAT

O construtor trabalha sobre NetStream nfdump. O Huawei pós-NAT em geral não
exporta IP/porta privados: para atribuição retroativa, cruzar IP público,
porta pública **observada**, protocolo e instante com os logs A10.
Um NETMAP por bloco de portas é **candidato**, não prova de contrato/usuário.
Se faltar porta ou não houver mapeamento temporal inequívoco, mostrar
**não resolvido**, sem inventar vínculo. A UI existente Investigar é o
caminho de verificação.

### Capacidades do RR Flow a avaliar em incrementos próprios

- Filtros por grupos cadastráveis (clientes, prefixos/ASNs favoritos, CDNs,
  DNS, países, serviços, whitelist/blacklist), usando a base atual.
- Painéis com origem/interface, RX/TX, agregações, rankings, exportação CSV,
  links de compartilhamento e autoatualização em leitura.
- Diagnósticos operacionais: Ping, Traceroute, scanner autorizado,
  Looking Glass, RDAP e IRR, com limites e autorização.
- Workflow de incidentes, evidências, confirmação, ação, histórico, relatório,
  integração por webhook/e-mail e mitigação opcional condicionada a aprovação.
- BGP FlowSpec/RTBH somente como projeto separado com simulação,
  validação de peer, salvaguarda contra falso positivo e rollback.

Não declarar esses itens completos nesta branch.

## Testes locais (servidor de homologação)

```bash
cd /opt/orbymon
PYTHONPATH=src .venv/bin/python -m unittest -v tests.test_rrflow_combined_filters
PYTHONPATH=src .venv/bin/python -m unittest -v tests.test_notify_telegram
PYTHONPATH=src .venv/bin/python -m unittest -v tests.test_admin_panel
```

Não ativar testes de integração que escrevam no MariaDB de produção.
A instalação desta branch exige revisão/merge, atualização do código
na homologação, testes e reinício **apenas** do painel administrativo
caso haja alteração de templates; o timer Telegram passa a executar o
novo Python na próxima rodada. A coleta NAT e NetStream não muda.
