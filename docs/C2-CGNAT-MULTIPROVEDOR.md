# C2 + CGNAT: perfis por provedor, A10 dinâmico e NETMAP determinístico

## Objetivo

Manter **um repositório de código único** para instalações OrbyFlow distintas. O
GitHub guarda código, testes, documentação e modelos *sem dados reais*.
Configurações efetivas, logs, chaves e mapas de clientes ficam no **servidor de
cada provedor**, sob permissões restritas. Nunca envie logs NAT, dumps brutos,
tokens Telegram, segredos RADIUS nem sessões de assinantes ao GitHub.

Modelo de planejamento (não lido pelo aplicativo):
`config-examples/cgnat-c2-provider.template.json`.

Exportação de **diagnóstico apenas**, sem senha, IP de cliente, pool CIDR ou
log de tradução, por padrão:

```bash
cd /opt/orbymon
python3 scripts/export-cgnat-c2-readiness.py --vendor a10
```

Para análise privada das redes cadastradas, explicitamente:

```bash
python3 scripts/export-cgnat-c2-readiness.py --vendor a10 --include-prefixes
```

**Não** versionar o resultado com `--include-prefixes`. O relatório verifica
presença de arquivos/serviços e lê metadados locais, **não** valida conteúdo
NAT, se os logs estão íntegros, se a tradução de uma conexão foi comprovada,
nem configura o OrbyFlow automaticamente.

## Selecionar a estratégia correta

| Tipo | Origem da atribuição | Estado |
| --- | --- | --- |
| A10 LSN dinâmico | Eventos `LSN:PortAllocated/PortFreed`, hora e tupla pública | Receptor `a10_nat`, log TSV e consulta por socket já existem. |
| NETMAP determinístico | Regras **revisadas**, intervalos de portas e vigência | Caminho `threat_netmap` separado; exige `cgnat-outbound.json` e `orby_netmap_versions`. |
| Outro CGNAT (Hillstone/MikroTik etc.) | Adaptador específico do fabricante comprovado | Não presumir disponibilidade de parser. |

O A10 com `cgnv6 enable-port-batch-v1`, pools LSN, cotas de portas,
`endpoint-independent-mapping` e `endpoint-independent-filtering` **não
vira NETMAP estático por isso**. Um evento pode trocar a porta pública;
a tela *Full Cone Sessions* é fotografia de sessões e **não** substitui o
histórico de alocação/liberação. Não exportar milhares de páginas dessa tela
como mecanismo de coleta contínua.

## Cadeia A10 já implementada

1. A10 envia RFC5424 para receptor dedicado TCP/5514 (destino/origem
   específicos devem ser verificados em cada instalação).
2. `fmn_filters.a10_nat` separa eventos `PortAllocated` e `PortFreed`,
   mantém tabela ativa e histórico recente, armazena TSV compacto por hora
   em `/var/log/orbymon/a10nat` e consulta o socket de `bidir.json`.
3. `fmn_filters.flow_rollup` faz lookup de
   `(IP_publico, porta_ORIGEM_publica, protocolo, timestamp)` enquanto
   processa arquivos Huawei, e grava `subscriber_ip` quando há resposta
   positiva. Use os contadores `nat_resolvido`, `nat_nao_resolvido` e
   `nat_consulta_falhou` para diagnosticar cobertura.
4. `fmn_filters.threat_intel` associa os fluxos agregados às listas C2 e
   gera os alertas tradicionais. **A porta de destino 443/80/etc no alerta
   não é a porta pública de origem necessária à atribuição CGNAT.**
5. `threat_netmap` é uma etapa *adicional, independente* e exclusiva de
   NETMAP determinístico; o marcador
   `skipped=cgnat_outbound_not_configured` não significa falha do receptor A10.

A correlação de um evento C2 com o NAT dinâmico e o assinante, quando
necessário comprová-la, deve usar registros de origem pública **com porta de
origem preservada**, protocolo, momento correto, histórico A10 completo e,
para titularidade, histórico PPPoE/Radius. O agregado F4 que zerou porta
efêmera não é evidência suficiente para refazer atribuição de forma
retroativa. Sem porta/horário, manter **não identificado**.

## Verificações seguras antes de automatizar C2 por A10

No servidor (somente leitura):

```bash
cd /opt/orbymon
python3 scripts/export-cgnat-c2-readiness.py --vendor a10
systemctl is-active orbymon-a10-nat.service
systemctl is-active orbymon-flow-rollup-huawei.timer
systemctl is-active orbymon-threat-intel.timer
journalctl -u orbymon-flow-rollup-huawei.service --since '30 minutes ago' --no-pager |
  grep -E 'nat_resolvido|nat_nao_resolvido|nat_consulta_falhou|AVISO' | tail -20
du -sh /var/log/orbymon/a10 /var/log/orbymon/a10nat
```

No A10 (comandos **somente leitura**, confirmar suporte na versão ACOS):

```text
show version
show clock detail
show ntp status
show cgnv6 logging statistics
show cgnv6 nat pool statistics
```

Verificar NTP e taxas de perda por **diferença entre duas leituras**;
contadores acumulados não provam perda da janela atual. A integridade e
framing RFC5424 do syslog A10 foram pontos de atenção anteriores:
`docs/A10_SYSLOG_AUDIT.md`, `docs/A10_SYSLOG_FRAMING_8K.md`.

**Não** reiniciar rsyslog, mudar A10/Huawei, rodar
`setup-cgnat-outbound.sh`, ativar NETMAP ou importar logs retroativos
sem validar a cobertura. O exportador e este modelo não fazem essas ações.

## Melhoria posterior, condicionada a evidências

Uma nova correlação C2 A10 pode percorrer os arquivos brutos Huawei pós-NAT
na janela recente e consultar `a10_nat.lookup_many` (e logs históricos
quando necessário) por tupla pública/tempo. Persistir fonte e nível de
confiança com estados `resolvido`, `sem_porta_origem`,
`sem_mapeamento`, `consulta_indisponivel`, `janela_incompleta`,
`ambiguo`, sem atribuir IP privado nos demais casos. Validar a taxa de
cobertura e os relógios antes de emitir alertas enriquecidos. **Não foi
implementada nem habilitada por este modelo/exportador**.

## Alerta operacional: conexões recusadas no receptor A10

No `src/fmn_filters/a10_nat.py`, `conexoes_recusadas` aumenta **somente**
quando uma conexão TCP chega com `peer` fora de `allowed_sources`.
**Não** equivale a conexões recusadas pelo A10, nem confirma saturação
de CPU/porta. Confirmar endereço remoto real antes de modificar a allowlist.

Se `eventos_allocated` e `eventos_freed` deixam de crescer enquanto
`conexoes_recusadas` dispara, a atribuição CGNAT fica degradada e
**não deve ser apresentada como confirmada**. Diagnóstico de leitura:

```bash
systemctl show orbymon-a10-nat.service -p Result -p NRestarts -p MemoryCurrent -p MemoryMax
ss -lntp | grep ':5514'
ss -tn state established '( sport = :5514 )'
sudo -u orbymon env PYTHONPATH=/opt/orbymon/src /opt/orbymon/.venv/bin/python - <<'PY'
from fmn_filters.bidir_config import read_config
cfg=read_config('/etc/orbymon/bidir.json')
print('Origens A10 autorizadas:', cfg.get('a10_sources'))
PY
# Capture somente SYN, sem payload NAT; avaliar em host autorizado.
timeout 12 tcpdump -nn -i any -c 20 'tcp dst port 5514 and (tcp[tcpflags] & tcp-syn != 0)'
```

Observar `NAT estado=...` em `journalctl -u orbymon-a10-nat.service`.
**Não** autorizar automaticamente um IP desconhecido: validar que pertence
ao A10 e que é o endereço correto de origem de logs. Não reiniciar
receptor nem A10 como primeira tentativa, pois reconexões e lacunas
podem prejudicar a trilha de auditoria.

Exportar NetFlow/IPFIX simples do A10 pode dar visibilidade adicional,
mas não substitui eventos PortAllocated/PortFreed. Templates IPFIX
específicos de NAT44/port-mapping, se suportados e validados na versão
ACOS instalada, podem ser uma segunda fonte de correlação mediante
coletor dedicado e testes de integridade, jamais uma substituição
automática de logs contínuos já existentes.
