# RR Flow — etapa 1B: Análise Avançada por grupos, rankings e visualizações

Esta etapa amplia a Análise Avançada existente, preservando filtros manuais,
consultas rápidas, favoritos anteriores, alarmes existentes, A10/NetStream
e o isolamento das configurações de cada servidor.

## Construtor por grupo ASN/CDN, país e serviço

- **Grupo ASN/CDN**: consome os grupos já cadastrados no Admin em
  `Monitoramento → Grupos de ASN`. Aceita ASNs e CIDRs de origem/destino,
  monta cláusula `src/dst as in [...] or src/dst net ...` validada e
  preserva a precedência de E/OU/NÃO do construtor.
  Um ASN ou CIDR cadastrado no grupo não garante identificação de aplicativo.
- **Serviços**: presets de portas + protocolos (Web, QUIC, DNS, SMTP,
  SSH/Telnet, RDP/SMB, VoIP, VPN, STUN, NTP e SQL). Classificação por
  portas não comprova serviço real, conteúdo ou ataque.
- **País exato no filtro nfdump**: `src/dst geo "BR"` usa a GeoDB binária
  compatível com nfdump. Não se deve apontar `NFGEODB` para um arquivo
  `*.mmdb` da MaxMind; `geolookup` prepara a GeoDB a partir do formato
  apropriado. Quando não configurado, o filtro retorna um erro explícito,
  não uma resposta vazia enganosa.
- **Ranking por país MaxMind**: se não houver GeoDB nativa, aproveita a
  `GeoLite2-City.mmdb` que o Admin já utiliza. Agrupa os até **500 IPs**
  mais relevantes da consulta. O resultado avisa que é **parcial** e
  separa o resumo global (todos os fluxos) dos grupos geográficos
  (top 500 IPs). É geolocalização de prefixo, não da pessoa.
  O IP e o ASN continuam enriquecidos via GeoLite2-ASN quando disponível.

## Rankings adicionais

- Redes IPv4 de origem/destino agregadas por /24 pelo nfdump;
  IPv6 não é representado nesses dois rankings.
- Flags TCP observadas (SYN sem ACK, SYN+ACK, RST, FIN e ACK).
  Categorias podem se sobrepor, por isso os valores não devem ser somados.
- País de origem e país de destino, com ressalvas da origem dos dados.
- Mantém todos os rankings existentes (IPs, portas, protocolo, ASN,
  interface, pares de IPs e fluxos individuais).

## Gráfico e visualizações

- Cada fatia temporal do gráfico SVG permite abrir o formulário de Análise
  Avançada com o filtro, modo, ordenação e janela UTC da fatia.
  Não executa a consulta por GET e exige autenticação existente.
- Visualizações pessoais (por usuário), diferentes de filtros soltos:
  filtro nfdump, ranking, ordenação, número de linhas, janela relativa
  ou personalizada e fuso. Salvas em `orby_analysis_views`; não são
  públicas entre operadores nem criam alarmes.
- Expiração de dados segue retenção atual (até 15 dias); visualizações
  antigas podem deixar de retornar dados normalmente.

## Implantação e compatibilidade

`scripts/update-fleet-safe.sh` cria a nova tabela e libera somente
SELECT/INSERT/UPDATE/DELETE nela ao usuário Admin. O instalador futuro
`setup-admin.sh` também inclui a migração. Não é necessário instalar
outro servidor agora. Não há alteração de timers, captura NetStream,
A10/NAT, mitigação, BGP nem disparos Telegram.

### Pré-teste sem atualizar a produção

No servidor de homologação (somente depois de publicada a branch do PR):

```bash
cd /opt/orbymon
git fetch origin feat/rrflow-analise-grupos-rankings-views-20261221
git worktree add --detach /tmp/orbyflow-rrflow-stage FETCH_HEAD
cd /tmp/orbyflow-rrflow-stage
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -p test_rrflow_stage2.py -v
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q
```

Isso executa testes em worktree isolado, sem trocar a branch da
instalação de produção. **Não executar SQL de migração ou restart**
durante esse pré-teste. Depois de testar, é possível remover o
worktree com `git worktree remove /tmp/orbyflow-rrflow-stage`
a partir da pasta `/opt/orbymon`.

Após os testes, integrar à `main`; só então usar o atualizador
seguro da frota e homologar no Admin com fontes reais.
