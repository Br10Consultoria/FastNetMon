# Instalação automática (servidor novo)

Um comando instala o OrbyFlow completo num **Ubuntu 22.04 ou 24.04** limpo: MariaDB, Python, coletor NetFlow,
Grafana, detecção, painel web, reputação, alarmes, saúde, backup, portas do CGNAT e ClickHouse.

```bash
sudo apt update && sudo apt install -y git
cd /opt && sudo git clone https://github.com/Br10Consultoria/FastNetMon.git orbymon
cd /opt/orbymon
sudo bash scripts/install.sh --public-host IP_OU_DOMINIO_DO_SERVIDOR
```

Leva de 10 a 20 minutos. No fim aparece a lista de serviços (todos `active`) e o que falta configurar.

## nfdump 1.7.3 — erro nos bytes JSON e grafico de banda

O Ubuntu 24.04 traz o nfdump 1.7.3. O bug [upstream de 18/10/2024](https://github.com/phaag/nfdump/commit/b1d2a1f3a885aca4257d73797634cf4a94e50fce) faz a saida `-o json` escrever contagem de **pacotes** no campo `in_bytes`, apesar de `nfdump -I` mostrar contadores corretos. Como Fase 2 e F4 importam JSON, isso subestima Mbps e afeta regras volumetricas.

O instalador chama automaticamente `setup-nfdump-fixed.sh` depois da instalacao de dependencias e **antes** de iniciar importadores. O script detecta especificamente 1.7.3/1.7.4; confere o hash exato do codigo upstream v1.7.5, compila e instala apenas `/usr/local/bin/nfdump`, preservando `/usr/bin/nfcapd` e os arquivos brutos.

Em servidor existente, execute, **sem reinstalar ou limpar bancos**:

```bash
cd /opt/orbymon
sudo bash scripts/setup-nfdump-fixed.sh --check # 1 = bug presente; 0 = sem problema conhecido
sudo bash scripts/setup-nfdump-fixed.sh
/usr/local/bin/nfdump -V
sudo -u orbymon /usr/local/bin/nfdump -V
```

Novo nfdump corrige **somente novos arquivos importados**. Registros antigos de MariaDB/ClickHouse foram gravados com bytes falsos e nao sao reescritos por esta operacao. Para reprocessar historico, use procedimento controlado com backup e checkpoints; nao apague tabelas de producao. **Nao multiplique novamente por 1024**: o sampling NetStream pode ja ter sido compensado em nfcapd e isso mascararia a causa verdadeira. Somente calibrar a F4 depois de dados limpos.

## Assistente de primeira instalacao

No servidor novo, execute `sudo bash scripts/install.sh --public-host IP_OU_DOMINIO` **diretamente em um terminal** (nao via pipe). Se nenhum exportador for definido em flags e ainda nao existir configuracao previa, abre um wizard. A coleta e o processamento Fase 2 sao iniciados por fabricante:

| Escolha | Automatizado | Pendente / validacao |
|---|---|---|
| Huawei (NetStream) | nfcapd UDP/2056 + Fase 2 | Confirmar exportacao no roteador, firewall e indices de borda |
| MikroTik (Traffic Flow) | nfcapd UDP/2057 + Fase 2 separada | Confirmar exportacao no roteador e tamanho da amostragem |
| Huawei + MikroTik | Ambos coletores + ambos importadores Fase 2 | F4 usa Huawei como fonte principal; nao soma fontes duplicadas |
| CGNAT A10 | Receptor TCP/5514, se informar IP de origem | Configurar syslog no A10 e validar eventos reais |
| CGNAT MikroTik/Hillstone | Selecao e topologia registradas | Parser de logs NAT por fabricante ainda pendente |
| Mitigacao BGP | Dados de fabricante/peer podem ser registrados | Nenhuma sessao ou anuncio BGP; segue em simulacao |

O wizard solicita blocos IPv4 publicos protegidos, pools CGNAT, redes CGNAT 100.64/10, ASN e ifIndex de uplinks. Com blocos e interfaces validos, liga rollup e detector F4 em **modo passivo**. Com blocos mas sem ifIndex, inicia apenas rollup. Sem blocos, nao inicia F4 (para impedir consumir arquivos sem classificacao). O modulo de reputacao de IPs e as demais funcoes nao dependentes de fornecedor continuam ativos.

A alteracao nao configura router/firewall/BGP; verifique a chegada de arquivos pelo `scripts/inspect-pilot.sh huawei` ou `mikrotik`. A conexao log NAT de MikroTik e Hillstone ainda **nao tem parser**; a selecao no wizard nao torna a correlacao por assinante funcional.

Para reexecutar o wizard em uma instalacao existente, use explicitamente `--wizard`: ele cria backup dos arquivos de rede antes de aplicar novas escolhas. Atualizacoes comuns (`git pull` e `install.sh` sem flag) preservam a configuracao e nao reabrem o assistente. `--no-wizard` desativa perguntas; `--nao-perguntar` tambem opera sem TTY.

## Opções

| Opção | O que faz |
|---|---|
| `--public-host H` | IP ou domínio usado no certificado HTTPS do Grafana (padrão: primeiro IP da máquina) |
| `--admin-user NOME` | primeiro usuário do painel (padrão `admin`) |
| `--timezone FUSO` | define explicitamente outro fuso, por exemplo `America/Sao_Paulo`; padrão `America/Bahia` na primeira instalação |
| `--huawei` | inicia o coletor Huawei UDP/2056 e o importador Fase 2; sem a opção, ambos ficam em modo neutro |
| `--wizard` | reabre o assistente em terminal, inclusive ao atualizar uma instalacao existente |
| `--no-wizard` | nao oferece perguntas iniciais; mantem modo neutro salvo flags explicitas | 
| `--a10-ip IP` | opcional: receptor de log NAT A10 na TCP/5514, restrito ao IP informado |
| `--mikrotik` | liga também o coletor NetFlow do MikroTik (UDP/2057) |
| `--sem-clickhouse` | não instala o ClickHouse (dashboards e detalhe ficam no MariaDB) |
| `--sem-grafana` | não instala o Grafana |
| `--sem-geoip` | não pergunta a licença MaxMind |
| `--nao-perguntar` | sem perguntas (pula o GeoIP se a licença não estiver em `/etc/GeoIP.conf`) |

### Fuso horário e sincronização

O instalador define **`America/Bahia` (UTC−3)** somente na primeira execução e guarda um
marcador em `/etc/orbymon/.timezone-initialized`. Em instalações já existentes sem marcador,
o fuso atual também é preservado quando o instalador é atualizado. Reexecutar o instalador **não desfaz** uma
mudança manual posterior. Para trocar o fuso quando necessário:

```bash
sudo timedatectl set-timezone America/Sao_Paulo
timedatectl status
```

A opção explícita `--timezone America/Bahia` substitui o fuso atual, mesmo após a primeira
instalação. Para verificar a precisão do **relógio**, confira `System clock synchronized` e
`NTP service` no `timedatectl status`: **alterar o fuso não sincroniza o horário**. Os registros
e datas UTC de banco, ClickHouse e consultas não devem ser convertidos manualmente.

`journalctl` normalmente mostra horários no fuso local; `journalctl --utc` permite consultar
os eventos em UTC. Horários de `last_ok` e `last_run` nas tabelas de reputação continuam UTC.

Requisitos: 4 GB de RAM (recomendado 16 GB), 20 GB livres, repositório em `/opt/orbymon`, acesso à internet
(pacotes do Ubuntu, Grafana, ClickHouse e PyPI).

## O que ele faz, em ordem

1. Pacotes do sistema (nfdump, MariaDB, Python, ferramentas de rede).
2. Usuário `orbymon`, diretórios e coletor NetFlow do Huawei (UDP/2056).
3. Ambiente Python em `/opt/orbymon/.venv`.
4. Banco `orbymon`, usuário do pipeline com senha gerada (`/etc/orbymon/pipeline.env`, 0640).
5. Ajuste do MariaDB à RAM.
6. Grafana com HTTPS (porta 3000) e dashboards.
7. Pares de IP, nomes de interface e GeoIP (pede a licença MaxMind; Enter pula).
8. Perfil CGNAT e detecção bidirecional; receptor do log NAT do A10.
9. Painel web (porta 8443) e o primeiro usuário, com **senha gerada** em `/root/orbyflow-painel-acesso.txt`
   (troca obrigatória e cadastro do 2FA no primeiro acesso).
10. Backup diário cifrado (`/etc/orbymon/backup.key`: guarde uma cópia fora do servidor).
11. Reputação, C2 e botnets (listas de ameaças a cada 10 min), análise automática de cada ataque (vetor, origens, carpet bombing) e resumo semanal no Telegram, alarmes por filtro (modelos desligados), clientes, linha de base, mitigação **em simulação** e saúde.
12. Tabelas agregadas e uso de portas do CGNAT.
13. ClickHouse (escolhe a versão certa para a CPU) e dashboards de tráfego nele.
14. Verificação dos serviços e resumo.

O log completo fica em `/var/log/orbyflow-install.log`. **A instalação com `--huawei` não inicia automaticamente a Fase 4**: primeiro configure a rede, as interfaces de observação e os limites de detecção. Serviços `*.timer` F4 inativos nesse estágio são esperados, não significam necessariamente erro. Se uma etapa falhar, o instalador diz qual; corrija e
rode de novo: as etapas prontas são preservadas (senhas, configuração e dados não são recriados).

## Depois da instalação

1. **Painel → Rede:** blocos do provedor, pools CGNAT, rede privada e ASN. A instalação vem com um exemplo:
   ajuste antes de confiar nos alertas.
2. **Roteador:** exportar NetStream/NetFlow para o servidor na UDP/2056 (MikroTik: 2057).
3. **A10:** log NAT para o servidor na TCP/5514.
4. **Painel → Telegram** e **E-mail/Webhook:** avisos.
5. **Painel → Clientes:** integração com o ERP. **Mitigação:** BGP (fica em simulação até você validar).
6. **Firewall** (o instalador não altera): 2056/udp só do roteador, 5514/tcp só do A10, 8443 e 3000/tcp só da
   rede de gerência.
7. Depois de 1 dia com tráfego: **Regras → aplicar a proposta de calibração**; com 3 dias, ligar o limite
   dinâmico em **Base**; ligar os alarmes por filtro com `sudo bash scripts/test-alarms.sh 60` como guia.
8. **Painel → C2 e botnets:** colar a Auth-Key gratuita do abuse.ch (https://auth.abuse.ch/) para a lista ThreatFox,
   a maior de C2 ativos. Sem ela, as outras listas funcionam.
9. **Painel → Grupos de ASN:** ajustar os grupos (Google, Meta, Netflix...) e cadastrar os blocos dos caches de CDN
   dentro do trânsito; o Grafana mostra em **Tráfego por grupo de ASN/CDN**.

## Ativar o pipeline Huawei apos uma instalacao neutra

Nao e necessario reinstalar o servidor. Execute as verificacoes e a ativacao gradualmente:

```bash
cd /opt/orbymon

# Confirme a recepcao real: arquivo rotacionado e contadores nao vazios.
sudo bash scripts/inspect-pilot.sh huawei
sudo ss -lunp | grep ':2056 '

# Caso o coletor nao esteja habilitado, ative so a coleta passiva.
sudo systemctl enable --now orbymon-nfcapd@huawei.service

# Fase 2: instala tabelas/timer, importa os arquivos elegiveis para MariaDB.
sudo bash scripts/setup-ip-analytics.sh
sudo journalctl -u orbymon-ip-huawei.service -n 40 --no-pager
sudo mariadb orbymon -e "SELECT COUNT(*) arquivos, COALESCE(SUM(flow_count),0) flows FROM orby_ip_ingested_files"
```

No **Painel > Rede**, cadastre os prefixos publicos protegidos, pools CGNAT, redes privadas e ASN. No **Painel > Bordas**, cadastre e revise os ifIndex dos uplinks para evitar dupla contagem. Nao aplique os IPs ou interfaces de exemplo do laboratorio.

Depois, apenas para habilitar o **rollup F4 de observabilidade**, salve um backup e edite `/etc/orbymon/bidir.json`: mude `"source": "none"` para `"source": "huawei"`; mantenha `"enabled": false` ate validar regras e limites. O rollup utiliza `source` mesmo quando o detector esta desabilitado.

```bash
CFG=$(readlink -f /etc/orbymon/bidir.json)
sudo cp -p "$CFG" "$CFG.bak.$(date +%Y%m%d-%H%M%S)"
sudoedit "$CFG"
sudo /opt/orbymon/.venv/bin/python -m fmn_filters.bidir_detector --config /etc/orbymon/bidir.json --validate
sudo systemctl enable --now orbymon-flow-rollup-huawei.timer
sudo systemctl start orbymon-flow-rollup-huawei.service
sudo journalctl -u orbymon-flow-rollup-huawei.service -n 50 --no-pager
sudo mariadb orbymon -e "SELECT COUNT(*) linhas, MAX(bucket_utc) ultimo_minuto FROM orby_flow_minute"
```

Apenas **depois** de validar trafego real, escopos, ifIndex e limites, altere `enabled` para `true`, valide novamente a configuracao e inicie `orbymon-bidir-huawei.timer`. Ele gera alertas passivos; nao ativa RTBH ou bloqueios. O receptor A10 e independente e deve ser configurado somente quando a origem do syslog for conhecida.

**Nota:** `systemctl is-active` do coletor comprova somente o processo, nao o recebimento. Arquivos vazios, faltando ou sem dados no `nfdump` exigem conferir NetStream no roteador, UDP/2056 e firewall. Os importadores so consideram arquivos elegiveis e rotacionados (idade minima de 45 segundos).

## Atualizar

```bash
cd /opt/orbymon && sudo git pull && sudo bash scripts/install.sh --public-host IP_OU_DOMINIO
```
Rodar o instalador de novo aplica as novidades sem perder configuração.
