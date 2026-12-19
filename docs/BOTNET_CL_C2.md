# OrbyFlow — botnet.cl e avisos C2 por NETMAP (etapa 1)

## Objetivo
Integrar a fonte pública `https://botnet.cl/api/v2/c2` ao detector C2 existente, manter
a correlação passiva Huawei/NETMAP e permitir avisos Telegram de contatos a C2
com IP privado *candidato*, com deduplicação por destino/família.

Nenhuma alteração é feita em BGP, firewall, CGNAT, Radius ou mitigação.

## Fonte de indicadores
- Fonte `botnet_cl` no painel **Investigação > C2 e botnets**; pode ser habilitada/desabilitada individualmente.
- JSON do site: lista de controladores com campos `ip`, `families`, `first_seen` e `last_seen`. Somente IPv4 literal global.
- Família exibida no campo Malware/indicador do painel. IPs C2 do feed são indicadores por IP; não pressupomos porta C2.
- Cache por 15 minutos, sem solicitar atualizações mais que o necessário para o timer de 10 minutos. Envia `User-Agent: OrbyFlow-threat/1.0`.
- Se a resposta falhar, vier vazia ou inválida, preserva o último arquivo válido. O status da fonte mostra a falha.
- O catálogo C2 é inteligência externa, não prova de que um assinante está infectado.

## Correlação / condições para aviso
Apenas linhas `category='bot'` na view restrita `orbymon.orby_threat_netmap_view`, resultado de correspondência
com origem pública, porta de origem observada, destino listado, protocolo, face Huawei pós-NAT e versão NETMAP vigente.
Registros da categoria `reputacao` não geram estes avisos. Não inventa porta privada ou atribuição histórica.

O processo continua executado pelo **timer existente** `orbymon-threat-intel.timer`; nenhum novo daemon ou poller é necessário.

## Telegram
No painel **Telegram**, marque:
**Contatos C2/botnets com IP privado candidato (Huawei + NETMAP)**.

A opção grava `ORBYMON_NOTIFY_C2_NETMAP='1'` em `/etc/orbymon/telegram.env`, preservando bot/chats
já existentes. O padrão é desativado para impedir spam sem consentimento.
Use o botão **Enviar mensagem de teste** antes de habilitar o C2.

- Apenas ocorrências novas de até 20 minutos.
- Até 5 mensagens por ciclo, distribuídas entre os chats configurados.
- No máximo um aviso por cliente privado/destino/família/chat, seguido de lembrete após pelo menos 60 minutos
  e ocorrência nova; uma janela sem ocorrência não gera avisos.
- Estado idempotente em `orbymon.orby_threat_c2_notify_state` (hashes de destinatário e caso).
- Grava a confirmação somente após envio com sucesso; falhas podem ser repetidas no próximo ciclo.
- Conteúdo HTML escapado. Sem token, chat IDs ou IPs privados nos logs.
- Somente alerta passivo: não há bloqueio automático, rota BLACKHOLE nem ação em rede.

## Instalação após testes locais
```bash
cd /opt/orbymon
git pull --ff-only origin main
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_botnet_cl_notify.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_threat*.py' -v
sudo bash scripts/setup-threat-intel.sh
sudo bash scripts/deploy-live-dashboards.sh
sudo systemctl restart orbymon-admin.service
```
Acesse o painel Telegram e ative a opção **Contatos C2/NETMAP** após confirmar o teste de envio.
Para verificar sem enviar mensagens:
```bash
cd /opt/orbymon
PYTHONPATH=src .venv/bin/python -m fmn_filters.notify_threat_netmap --dry-run
journalctl -u orbymon-threat-intel.service -n 80 --no-pager | grep -E 'botnet_cl|NETMAP C2|Telegram'
mariadb orbymon -e "SELECT name,status,entries,last_ok,error FROM orby_threat_sources WHERE name='botnet_cl';"
mariadb orbymon -e "SELECT category,COUNT(*) registros,COUNT(DISTINCT private_ip) ips FROM orby_threat_netmap_view GROUP BY category;"
```
Nota: `notify_threat_netmap --dry-run` só simula contagens quando o checkbox foi ativado e a
configuração Telegram está válida; não envia mensagens nem grava notificações.
As Auth-Keys do ThreatFox e URLhaus são independentes e não são alteradas.

## Operação
Inspecione a origem `botnet_cl` e confira o dashboard antes de interpretar alertas. O NetStream é
amostrado; um contato não observado não aparece. IP privado NETMAP é candidato, não vínculo de contrato.
Verifique no BNG/histórico PPPoE e confirme indicadores por outras fontes antes de qualquer intervenção.

## Diagnóstico: NETMAP C2 indisponível

O correlacionador adicional de C2/NETMAP depende da configuração local
`/etc/orbymon/cgnat-outbound.json` com as faces Huawei pós-NAT corretas.
Instalações que não possuem esse módulo agora reportam
`NETMAP C2: {... 'skipped': 'cgnat_outbound_not_configured'}`
em vez de um aviso genérico de `FileNotFoundError`. Isso **não ativa a
correlação**: apenas informa que ela não foi configurada.

Verificação somente leitura:

```bash
ls -ld /etc/orbymon/cgnat-outbound.json /var/lib/orbymon/flows/huawei
sudo -u orbymon test -r /etc/orbymon/cgnat-outbound.json && echo "config legível" || echo "config ausente ou ilegível"
sudo -u orbymon bash -c 'cd /opt/orbymon && PYTHONPATH=src .venv/bin/python -c "from fmn_filters.cgnat_outbound import load; c=load(); print([(f[\"index\"],f[\"role\"]) for f in c[\"interfaces\"]])"'
```

Em caso de configuração ausente, não definir ifIndex nem inventar mapeamento:
revisar interfaces Huawei, face pós-NAT, NETMAP efetivo e permissões antes
de habilitar, conforme `scripts/setup-cgnat-outbound.sh`. Configuração
inválida, permissões negadas e erros de acesso ao banco continuam falhando
explicitamente, sem ser tratados como componente opcional.

