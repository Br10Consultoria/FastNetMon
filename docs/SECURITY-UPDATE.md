# Atualização de segurança passiva (Huawei / CGNAT)
 
Nenhuma alteração no roteador, firewall, NAT, BGP ou mitigação. Não habilite
mitigação para testar. A detecção registra candidatos, não confirma ataques.
 
## Atualização com teste antes de alterar o checkout de produção
 
Em servidor existente com /opt/orbymon e .venv funcional:
 
    cd /opt/orbymon
    git fetch origin main
    git log -1 --oneline origin/main
    # Em um worktree temporário, execute PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q.
    # Somente após todos os testes aprovados, faça fast-forward para o mesmo SHA.
 
No ambiente MikroTik que não usa socket A10, configure o drop-in de
orbymon-flow-rollup-huawei.service com:
 
    [Service]
    Environment=ORBYMON_NAT_LOOKUP=off
 
Preserve os outros drop-ins. O padrão permanece a10, portanto não aplique
este ajuste ao servidor A10. Sem resolução, F4 grava fluxos públicos e
deixa subscriber_ip do pool em branco. F4 reserva até oito posições
recentes por lote; limite de tempo entre arquivos, não timeout de arquivo.
O atraso histórico e a cobertura de exportação precisam ser verificados.
 
    sudo bash scripts/setup-health.sh --cgnat mikrotik
    sudo bash scripts/setup-cgnat-outbound.sh
    sudo bash scripts/deploy-cgnat-investigation.sh
 
Os dois últimos comandos pressupõem a configuração CGNAT existente.
Se ela não existe, confirme ifIndex e pool antes de criar. A primeira
instalação não habilita automaticamente os timers CGNAT. Confira o
journal de orbymon-flow-rollup-huawei e orbymon-ip-huawei.
Teste cgnat_live em dry-run, depois valide os services e timers existentes.
 
## Resolução NETMAP
 
Salve localmente /ip firewall nat export (não importe nem aplique o
export no roteador). O importador suporta cadeias simples, alcançáveis
por jump com src-address, prefixos IPv4 de mesmo tamanho e intervalos
TCP/UDP. Ignora regras desabilitadas. Não simula todas as regras RouterOS;
revise precedência, exceções, conexões preexistentes e atribuição de IP.
Use somente um intervalo de vigência verificado, com fuso. Não presuma
vigência histórica ou futura. Exemplo de CLI (substitua os valores de data):
 
    umask 077
    PYTHONPATH=src .venv/bin/python -m fmn_filters.netmap_lookup --import-export /root/nat.rsc --valid-from INICIO_ISO_COM_FUSO --valid-until FIM_ISO_COM_FUSO > /root/netmap-review.json
 
A consulta cgnat_live --dry-run --netmap-snapshot /root/netmap-review.json
--json permite revisar candidatos a IP privado. Para produção opcional,
instale um snapshot revisado root:orbymon 0640 em /etc/orbymon e configure
um drop-in para orbymon-cgnat-outbound.service com
 
    [Service]
    Environment=ORBYMON_NETMAP_SNAPSHOT=/etc/orbymon/netmap-reviewed.json
 
Recarregue systemd e valide o serviço. Evidências privadas ficam somente
em /var/lib/orbymon-netmap (0700, arquivos 0600, até 300 arquivos/7 dias,
janela observada e origem sinalizada). Não são guardadas no resumo Grafana
nem enviadas ao Telegram. Não representam log NAT exaustivo ou prova de
identidade: confirme histórico PPPoE/RADIUS e o equipamento. O snapshot
expirado não deve atribuir assinantes; arquive versões separadamente.
 
## Detecção e telemetria
 
O motor raw compara uma face por sentido, analisa TCP/UDP/ICMP, registra
flags TCP acumuladas por registro, candidatos de concentração por destino,
porta, protocolo e minuto final. Critérios iniciais editáveis em
cgnat-outbound.json: distributed_member_mbps=8, distributed_member_pps=2000,
distributed_total_mbps=30, distributed_total_pps=6000 e icmp_mbps=50.
Mesmo conjunto de origens em destinos distintos na janela eleva a suspeita;
tráfego legítimo pode corresponder. IP público compartilhado não equivale
a um assinante. Janelas sobrepostas não são incidentes independentes.
 
A coleta IF-MIB lê ambos os sentidos com um GET por interface e compara
o sentido da face selecionada com os fluxos na janela. A razão não prova
perda: amostragem, janela de exportação e critérios de face influenciam.
Registros com ifIndex entrada=saída são indício, não confirmação de loop.
O painel restrito apresenta grupos, telemetria e estado de cobertura.
O Grafana usa o resumo público existente. Telegram CGNAT usa o opt-in e
o cooldown existentes; valide em dry-run antes de ativar.
 
## Zabbix opcional
 
Crie token API de leitura restrita aos itens de interesse. Configure
/etc/orbymon/cgnat-zabbix.json root:orbymon-admin 0640, sem credenciais no
Git, com o formato (IDs e URL ilustrativos):
 
    {"url":"https://zabbix.example/api_jsonrpc.php",
     "token_file":"/etc/orbymon/cgnat-zabbix.token",
     "items":{"cpu_pct":"12345","memory_pct":"12346",
              "connections":"12347","connections_max":"12348"}}
 
Apenas cpu_pct é obrigatório; os itens precisam existir e fornecer as
unidades indicadas. Token arquivo root:orbymon-admin 0640, TLS válido.
A API item.get lê somente esses IDs; dados antigos/inválidos são
indisponíveis, não zero. Sem consulta direta ao CCR.
 
    sudo -u orbymon-admin env PYTHONPATH=/opt/orbymon/src /opt/orbymon/.venv/bin/python -m fmn_filters.admin.cgnat_zabbix --dry-run
    # Após êxito: systemctl start orbymon-cgnat-zabbix.service
    # Confira o journal e somente então habilite orbymon-cgnat-zabbix.timer.
 
## Limites de homologação
 
Verifique o mesmo período e sentido do SNMP, os 14 arquivos raw, atraso
F2/F4, uso de disco e duração dos serviços. Não reative o importador NAT
dinâmico MikroTik sem o piloto descrito em mikrotik-nat-pilot.md.
O baseline adaptativo F4 existente continua opt-in e requer histórico e
calibração. O novo correlacionador não substitui a homologação dos scans
lentos, da integração RADIUS, nem a validação no ambiente A10.
