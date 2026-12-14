# Evolução de segurança passiva — etapa inicial

Sem alterações em roteadores, BGP, firewall, NAT ou mitigação. O novo motor acrescenta ao relatório JSON bruto existente **security_signals**: alvos compartilhados por duas ou mais origens públicas do pool no mesmo minuto final de fluxo, picos de pacotes pequenos e registros com input/output ifIndex igual. Não representa confirmação de botnet ou loop. Limiares iniciais conservadores de investigação (1.000 PPS OU 5 Mbps por origem/alvo; 10.000 PPS e até 128 bytes médios para pacotes pequenos). Resultados limitados a 40 por categoria, com total separado. Não altera severidade nem Telegram; não soma faces. Apenas a face pós-NAT é analisada, usando pools e exclusões do perfil. A ausência de interface no exportador impede confirmar recirculação. Não interpreta contagem de registros como conexões.

## Validação
    cd /opt/orbymon
    PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -q
    sudo bash scripts/security-diagnostics.sh
    PYTHONPATH=src .venv/bin/python -m fmn_filters.cgnat_live --dry-run --json

Para replay, informe --end com timestamp UTC fechado dos últimos 48h. O dry-run não grava. Na execução normal, os novos sinais integram o JSON restrito de evidências, não o resumo Grafana. Não são enviados pelo Telegram.

## NETMAP manual, somente investigação
Copiar SOMENTE o export NAT para arquivo local root 0600, sem enviar configuração de cliente ao GitHub. A CLI resolve blocos CIDR iguais e faixas fixas de portas, verifica caminho de jumps simples e ignora regras disabled. Não simula completamente precedência, exceções, outras tabelas ou conexões existentes. Resultado candidato, não identidade de assinante. Confirmar vigência das regras e RADIUS. Não guarda automaticamente o export, não grava no banco.
    PYTHONPATH=src .venv/bin/python -m fmn_filters.netmap /root/nat.rsc --public 192.0.2.145 --port 12487 --protocol udp --at 2026-12-14T14:01:00Z --valid-from 2026-12-14T00:00:00Z --valid-until 2026-12-15T00:00:00Z

Datas e IP de documentação são exemplos; não presumir validade histórica.

## Pendências antes da homologação
- F4: obter a exceção específica de rollup (falha NAT já preserva os fluxos); verificar banco/ClickHouse e fila F2. Não mascarar erros.
- Confirmar ifIndex e direção de ambas as VLANs, comparar SNMP/NetFlow na mesma janela; revisar sequência de exportação e amostragem.
- Importação NETMAP versionada, validação integral de precedência e integração com RADIUS/F4. Separar perfil MikroTik do A10; não ativar IPFIX NAT ou consultar CCR durante sobrecarga.
- Completar flags TCP/ICMP, correlação de CPU/PPS/conntrack via Zabbix, baseline, painel e Telegram de novos sinais. Homologar ambos os ambientes e replay dos incidentes reais antes de liberar.
