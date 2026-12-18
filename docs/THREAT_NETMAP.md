# C2/botnets — correlacao de IP privado com CGNAT NETMAP

## Objetivo
Exibir no Grafana e no painel `Investigação > C2 e botnets` o IP privado **candidato** e a **porta de origem pública** dos contatos cuja origem passou por NETMAP deterministico.

## Fonte e limites
- A deteccao legada permanece em `orby_threat_hits` (fluxos F4, com A10 se configurado).
- Evidencias novas vêm de arquivos `nfcapd` Huawei **post-NAT** (interface/direcao explicitamente configuradas em `/etc/orbymon/cgnat-outbound.json`).
- Somente quando o destino consta de lista de ameacas e existe IP publico + porta publica de origem + protocolo + horarios dentro de uma unica versao NETMAP vigente e sem ambiguidade e gravado o IP privado candidato.
- Porta privada de origem **nao e conhecida** e nao deve ser inferida a partir de `to-ports`. O candidato NETMAP nao equivale a cadastro de assinante e nao prova infeccao.
- Sem captura de pacote, sem Radius, sem consultar/mudar o roteador, sem bloqueios. Coleta NetStream amostrada pode omitir conversas curtas.
- Uma versao NETMAP ativada agora NAO serve para atribuir historicamente trafego antes de sua vigencia.
- Correlacao independente de hits do rollup F4: cada ciclo pesquisa diretamente nos fluxos Huawei uma janela de 15 minutos, inclusive quando o cursor F4 produz janela vazia. Usa INSERT IGNORE para evitar duplicacao.
- Processamento bruto por ciclo limitado (40 min de janela, 80 arquivos, 3000 evidencias, 180s); arquivos faltantes/falhas/cortes aparecem nos logs. Dados novos entram quando novos fluxos forem observados, sem preenchimento automatico dos ultimos 7 dias.
- Registros privados ficam em `orbymon_private.orby_threat_netmap_evidence`; o Grafana e o admin consultam apenas a view `orbymon.orby_threat_netmap_view`, sem acesso ao inventario de regras NAT ou a todos os fluxos privados.

## Implantacao
```bash
cd /opt/orbymon
git pull --ff-only origin main
sudo bash scripts/setup-threat-intel.sh
sudo bash scripts/deploy-live-dashboards.sh
sudo systemctl start orbymon-threat-intel.service
```

Verificacao:
```bash
sudo journalctl -u orbymon-threat-intel.service -n 60 --no-pager
sudo mariadb orbymon -e "SELECT private_ip,public_ip,public_port,remote_ip,remote_port,protocol,category,last_seen FROM orby_threat_netmap_view ORDER BY last_seen DESC LIMIT 20;"
sudo systemctl is-active orbymon-threat-intel.timer
```

Nenhuma linha na view apos implantacao nao significa ausencia de C2: pode nao haver novos contatos, a amostragem pode ter perdido a conversa, a porta pode faltar, a face post-NAT pode nao estar configurada ou o NETMAP pode nao estar vigente/nao ser unico.

A mensagem `Listas com falha: 2` para ThreatFox e URLhaus sem Auth-Key e independente deste recurso. As chaves nao sao alteradas.
