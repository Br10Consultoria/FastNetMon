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


## Classificação privada antes da agregação (NETMAP)

O modo raw resolve cada registro TCP/UDP elegível usando IP público, porta de
origem, protocolo e vigência do snapshot revisado. Só depois agrupa por IP
privado e protocolo. A análise considera todos os registros disponíveis na
face selecionada, antes de limitar o ranking e as evidências. Não consulta
RADIUS, borda nem CGNAT. Não modifica equipamentos. Uma atribuição de IP
privado continua sendo candidata, não identificação de pessoa.

- `bulk_compatible`: tráfego TCP/443 elevado, concentrado em poucos
  destinos, com pacotes grandes estimados e sem indicador forte. Requer
  revisão, não é prova de tráfego legítimo.
- `traffic_review`: volume, scan isolado ou concentração que merece revisão.
- `possible_attack`: sinais mais fortes, como PPS de pacotes pequenos,
  registros TCP SYN/RST ou ACK pequeno, ICMP, UDP/80 multidestino,
  scans combinados ou origens recorrentes em destinos distintos com
  portas incomuns. Ainda é candidato passivo.
- `private_candidate` e `shared_aggregate_candidate`: resumo público de
  candidato privado ou pressão agregada, respectivamente. Volume sozinho
  não gera alerta de alta prioridade. Ausência de mapeamento não suprime
  sinal público forte. Nenhum ASN ou serviço é liberado indiscriminadamente.

O painel restrito usa o banco separado `orbymon_private`, pois instalações
antigas concedem ao Grafana SELECT amplo em `orbymon.*`. O setup cria o
banco/tabela e concede apenas ao escritor do pipeline e ao administrador.
Verifique permissões locais adicionais, inclusive globais, se houver.
O resumo público e Telegram não incluem IP privado; consulte a rota
CGNAT — investigação de saída com permissão NAT. A análise privada guarda
até 80 origens/protocolos, oito tuplas auditáveis por origem sinalizada,
e histórico de sete dias com limpeza em ciclos NETMAP. Não substitui
um log NAT integral. Os arquivos protegidos anteriores continuam existentes.

O histórico mostra mediana do pico de janelas não sobrepostas nas quais
o IP aparece no ranking, sem assumir zero para janelas ausentes e sem
ajustar limiares automaticamente. O ASN é consultado apenas em MMDB local,
quando configurado; registros existentes de reputação são contexto de
destino/porta com intervalo sobreposto, não prova de malware ou de serviço.
Não há consulta externa por fluxo. A vigência do snapshot aparece no painel
e no journal, com aviso nas últimas 24 horas; não é renovada automaticamente.

Após os testes em worktree, execute `bash scripts/setup-cgnat-outbound.sh`
no checkout atualizado para instalar a nova tabela/permissões e recarregar o
painel. Preserve o snapshot e drop-ins existentes. Não habilite Telegram até
validar a classificação com os fluxos reais e simular as notificações.

Reprodução de janela histórica (até 48 horas, somente leitura):
```bash
PYTHONPATH=src .venv/bin/python -m fmn_filters.cgnat_live \
  --end 2026-12-15T12:40:00Z --dry-run \
  --netmap-snapshot /etc/orbymon/netmap-reviewed.json --private-summary
```

`--private-summary` omite a listagem antiga de todas as tuplas; a opção
`--json` inclui o relatório detalhado privado em dry-run. Não compartilhe
a saída sem autorização. Valide cobertura, memória, tempo do ciclo,
classificação, permissões e armazenamento antes de ativar notificações.


## NETMAP gerenciado pelo painel — vigência indeterminada

Para o ambiente com mapeamento determinístico já revisado, o operador pode
autorizar a migração inicial mantendo o início de vigência original:

```bash
ORBYMON_NETMAP_KEEP_REVIEWED=1 bash scripts/setup-cgnat-outbound.sh
```

Esse comando só semeia o histórico se estiver vazio e existir
`/etc/orbymon/netmap-reviewed.json`. O snapshot original permanece intacto.
A opção é uma declaração do operador de que as regras revisadas continuam
válidas até a próxima mudança. Não a use para regras vencidas ou alteradas.

Na página CGNAT — investigação de saída, abra Gerenciar mapeamento NETMAP.
Envie o export NAT .rsc ou cole o texto (limite da requisição 256 KiB).
A prévia valida a sintaxe suportada, pools configurados e sobreposições
de IP público/porta/protocolo; confira também precedência e exceções no export.
A ativação requer confirmação, CSRF e usuário autorizado para NAT com 2FA.
As versões ficam no banco restrito `orbymon_private`; não há GRANT ao Grafana.
O detector seleciona a versão vigente pelo fim da janela, sem reiniciar
serviços. Em janela de transição, registros anteriores ao início da versão
selecionada ou que cruzem a mudança ficam sem atribuição, não são remapeados.
Se o banco estiver indisponível, a análise pública continua sem recorrer a
um snapshot local possivelmente obsoleto. Quando não houver versão gerenciada,
o snapshot local configurado continua como opção compatível.

A nova versão começa na confirmação no servidor, não retroativamente.
Importe imediatamente ao alterar o CGNAT. Se o pool público mudou, atualize
primeiro os pools configurados para a análise. Não há acesso direto ao
equipamento nem renovação periódica. A leitura local explícita por
`--netmap-snapshot` continua disponível para investigações isoladas; para
reproduzir o histórico gerenciado use `--netmap-managed --dry-run` com o
ambiente do pipeline. O arquivo estático antigo não é atualizado pelo painel.



## Grafana — NETMAP e investigação por IP privado

O dashboard CGNAT de sinais de saída original permanece público. A nova
página usa o histórico privado já gravado, inclusive as janelas anteriores
a esta atualização ainda retidas. Não cria novos coletores nem altera F4,
F2, regras NAT, Telegram ou equipamentos.

Instale com MariaDB 10.6+ (JSON_TABLE), escolhendo uma opção:

```bash
bash scripts/deploy-netmap-grafana.sh --private-ips
# ou, para Grafana compartilhado:
bash scripts/deploy-netmap-grafana.sh --public-only
```

A primeira opção permite consultas às três views resumidas por IP privado.
Todos os usuários com acesso ao datasource Grafana podem consultar essas
views, mesmo se um dashboard estiver oculto. Use somente em Grafana
restrito à equipe autorizada. Não concede acesso a regras NETMAP nem ao
JSON bruto do histórico privado. O modo public-only revoga os grants
específicos e gera apenas painéis de cobertura/estado. O script verifica
as credenciais locais e os privilégios reais do datasource antes de
instalar. Não muda as senhas existentes nem reinicia serviços.

A Central OrbyFlow, CGNAT e painéis de segurança recebem links para
`/d/orbyflow-cgnat-netmap`. O painel mostra cobertura, vigência, registros
não mapeados, estado do detector, ranking por IP privado, classificação,
picos, histórico, destinos, ASN e contexto de reputação, além de grupos
distribuídos. As consultas funcionam via MariaDB também quando a coleta
principal usa ClickHouse. Os dados são estimados, janelas sobrepostas
não equivalem a incidentes independentes, e rankings são limitados.
Os painéis legados A10 continuam exclusivos daquele tipo de telemetria;
o NETMAP não preenche retroativamente todas as tabelas de outros motores.
O script faz consultas SQL reais e valida JSON antes da instalação;
verifique renderização e desempenho das consultas no Grafana do servidor.
