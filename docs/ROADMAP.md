# Próximas etapas (OrbyFlow)

Ordem pensada para deixar **detecção e alarmes certeiros antes da mitigação**.

## Feito
- Detecção bidirecional CGNAT-aware, calibração, Telegram, painel com 2FA.
- Investigação de denúncias (log NAT do A10), reputação (listas, DNSBL, AbuseIPDB).
- Análise avançada com filtros nfdump e filtros salvos; dashboards padronizados a partir do export
  validado em produção (`grafana/exports`) e sem blocos fixos do provedor (`orby_net_prefixes`).
- **Alarmes por filtro** ([ALARMES.md](ALARMES.md)): filtro nfdump + condições fixas ou relativas à média,
  incidente aberto → resfriando → encerrado, histórico por alarme, teste com o tráfego real e Telegram com
  top alvos/origens e assinante CGNAT.
- **Linha de base por hora e exceções** ([BASE.md](BASE.md)): limite dinâmico por hora (dias úteis/fim de
  semana, nunca acima do fixo), exceções por IP/rede/ASN com validade, limite próprio por IP, “acima do habitual”
  nos alarmes por filtro. Active timeout do NetStream em 1 minuto aplicado no NE8000.

- **Relatório por cliente/IP** ([CLIENTES.md](CLIENTES.md)): ataques, alarmes, tráfego e listas num período, com texto
  para resposta de abuso.
- **E-mail e webhook** ([AVISOS.md](AVISOS.md)): todos os avisos também por SMTP e webhook.
- **Backup** ([BACKUP.md](BACKUP.md)): diário, cifrado, com cópia externa opcional e restauração assistida.
- **Saúde** ([SAUDE.md](SAUDE.md)): coleta, atrasos, disco, serviços e tempo de execução, com aviso no Telegram.

- **Clientes e RADIUS** ([CLIENTES.md](CLIENTES.md)): clientes com prefixos dedicados e login PPPoE pelo `radacct`
  nos avisos e na investigação.
- **Ferramentas** (página Ferramentas do painel): RDAP com contato de abuso, AS com prefixos anunciados, DNS, ping e
  traceroute a partir do servidor, busca de AS por nome (lista do RIPE atualizada todo dia), tudo auditado.



## Pendente para a revisão do Grafana e do painel administrativo

**Relatório e exportação de IPs por tipo de endereço.** Permitir gerar listas separadas de IPs privados e públicos, com a mesma seleção na tela e no CSV. Começar pelos painéis do Grafana e depois aplicar a mesma classificação na interface administrativa.

- Permitir escolher o endereço de origem ou de destino, a família IPv4 ou IPv6 e o período. Preservar os demais filtros ao exportar. Em consultas NAT, identificar explicitamente o endereço observado antes ou depois da tradução quando disponível.
- Proposta de categorias para validação com a operação: públicos unicast globais, privados (IPv4 RFC 1918 e IPv6 ULA), compartilhados CGNAT (`100.64.0.0/10`) e outros especiais. Separar valores ausentes ou inválidos. Não classificar automaticamente todo endereço fora das redes privadas como público.
- Respeitar as permissões de CGNAT e a origem dos dados de cada painel. O filtro não deve conceder ao Grafana acesso a dados privados de assinantes. Não inferir titularidade pelo endereço.
- Validar os limites de cada faixa, fluxos mistos com uma ponta pública e outra privada e a mesma seleção no Grafana, no painel e na exportação. Conferir um único cabeçalho no CSV, o conjunto de endereços e os totais, inclusive com paginação. Sinalizar qualquer limite de exportação.

## 5. Operação
- Várias fontes (outros roteadores).

## 6. Mitigação
- **RTBH implementado** ([MITIGACAO.md](MITIGACAO.md)): simulação → validação da sessão BGP → aprovação manual →
  automático (só com calibração estável). Travas, reconciliação, painel e avisos.
- Próximo: FlowSpec (descartar/limitar só o tráfego do ataque) depois de o RTBH estar validado em produção.

## Renomear para OrbyFlow
1. ~~Nome visível (painel, Grafana, Telegram, e-mail, documentação)~~ — feito.
2. Identificadores internos (`/etc/orbymon`, serviços `orbymon-*`, banco/tabelas, usuários) com
   migração assistida e janela de manutenção.
