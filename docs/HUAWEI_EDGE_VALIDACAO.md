# Homologacao Huawei: banda por ASN/CDN e fronteira

O painel ASN/CDN usa janelas de 60 segundos (os pares de IP sao agregados por minuto de fim de fluxo). Filtra conversas local/remoto pelos prefixos IPv4 sincronizados e IPv6 declarados no F4. O painel de uplinks inclui todo o trafego observado na fronteira, inclusive terceiros. O ASN 0 significa desconhecido: confira GeoLite2 ASN e o exportador. A coleta e os dados brutos nao sao modificados.

## Opt-in por instalacao

Em /etc/orbymon/bidir.json, ajuste observation_ifindexes.in e .out para as interfaces reais de borda. Ative strict_edge_direction=true somente depois de confirmar que o Huawei exporta direction=0 na entrada e direction=1 na saida. A opcao descarta registros com direcao ausente ou oposta no F4 e nos paineis ASN/CDN. Por padrao e false para preservar exportadores antigos. Nao e uma deduplicacao universal: configure um unico ponto de observacao por fronteira e valide com SNMP. Nao altere counter_multiplier se nfdump ja expandiu sampling.

Cadastre todos os prefixos protegidos do provedor (incluindo ipv6_protected_cidrs), sem incluir blocos de terceiros sem autorizacao. Execute scripts/deploy-live-dashboards.sh apos mudar a configuracao para renderizar os filtros locais. Sem lista de ifIndexes, o painel de uplinks mostra as interfaces observadas, nao necessariamente uplinks reais.

O F4 aplica a opcao aos proximos arquivos; nao reprocessa historico. O dashboard ASN/CDN consulta historico com os filtros atuais. Compare cinco minutos completos com SNMP e considere o atraso de exportacao, sampling e agregacao por fim de fluxo. Nao habilite mitigacao BGP nesta etapa. O NAT MikroTik continua pendente.

## Atualizacao

Com arvore Git limpa: git pull --ff-only origin main; PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -q; sudo bash scripts/deploy-live-dashboards.sh. Nao e necessario reinstalar Grafana ou limpar banco.
