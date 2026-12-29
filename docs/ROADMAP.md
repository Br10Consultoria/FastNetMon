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



## Em homologação — investigação por tipo de IP

O painel administrativo em `/trafego-portas` e os seis painéis de tráfego Huawei do Grafana permitem filtrar tipo e família por origem e destino. O Admin exporta evidências e listas de IPs únicos. Ver [critérios e limites](EVIDENCIAS-CGNAT-ATAQUES.md).

Pendências no piloto incluem conferir os filtros com dados reais e permissões por perfil, medir latência e avaliar a extensão a consultas com endereços pré e pós-NAT identificados.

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
