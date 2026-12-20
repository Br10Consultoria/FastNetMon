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
   portas (0–65535), flags TCP, interfaces por ifIndex e limiares de bytes/
   pacotes por **registro de fluxo**. O operador monta campos com E, combina
   blocos adicionais por E/OU e pode negar o bloco com NÃO.
4. O filtro resultante é exibido no campo manual para revisão. Não roda
   automaticamente ao clicar em **Adicionar critérios ao filtro**.
   Pode ser executado, salvo ou convertido em **Alarme** usando o atalho da
   lista de filtros salvos (página Alarmes já existente).
5. Toda consulta continua sujeita aos limites existentes do nfdump
   (tempo, tamanho, retenção, autenticação, auditoria). Sem execução shell
   ou mudanças em roteadores, BGP, firewall ou CGNAT.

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
