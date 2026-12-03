# Observação passiva de varreduras TCP (Huawei)

Instalação em servidor OrbyFlow existente: `sudo bash scripts/setup-scan-watch.sh`.
Menu Investigação → Varreduras TCP. Não altera o roteador, mitigação, CGNAT, filtros ou escopos de proteção.
A cada dez minutos (atraso de três minutos), analisa a última janela fechada da F2 no MariaDB, usando uma face NetStream por sentido e os prefixos cadastrados da rede própria e dos clientes BGP. Não tenta reprocessar períodos perdidos. Mantém 30 dias de suspeitas, com até 50 pares de evidência por suspeita. Consultas limitadas e transação por janela: erro não grava resultado parcial.

Limiares iniciais: 5 IPs distintos numa mesma porta TCP de serviço de risco (horizontal), ou 8 portas de serviço distintas para o mesmo destino (vertical). A F2 não tem flags ou porta de origem; detecção é candidata, não prova de ataque, conexão iniciada ou falha de autenticação. Uma conexão breve pode não ser amostrada. Os números de IPs/portas distintos não são multiplicados pela amostragem. Tráfego legítimo pode corresponder ao padrão. Não alimenta mitigação nem eventos de DDoS.

Consulta manual: IP origem e/ou destino, porta TCP opcional, intervalo até 2h com fuso, mostra pares amostrados, minutos UTC, rede local e interfaces. Não exige limiar. Ausência de evidência não invalida denúncia. Para atribuição individual CGNAT, são necessários logs de tradução com IP e porta públicos, protocolo, horário e, conforme NAT, destino. Para confirmar autenticação, usar logs do serviço remoto. Para pequenas varreduras, coletor sem amostragem em ponto adequado é necessário para melhorar cobertura; não garante identidade de atacante.

Validação sem gravação: com ambiente pipeline carregado, `PYTHONPATH=src .venv/bin/python -m fmn_filters.scan_watch --dry-run`.

## Auditoria SMTP TCP/25

Todo par elegível observado com porta de destino TCP 25 é contabilizado, sem exigir cinco destinos. Os sinais SMTP são agrupados por origem, sentido e janela; os destinos, redes, interfaces e registros permanecem disponíveis. O padrão horizontal de cinco destinos é preservado no detalhe. Saída é suspeita para revisão de política de firewall; entrada é informativa. Nenhum destino é dispensado por ASN ou DNS. A consulta manual aceita somente a porta (sem IP) com os mesmos limites de tempo e resultados. A tela separa SMTP das varreduras. A observação não prova passagem pelo firewall, sessão estabelecida, spam ou envio de mensagem; correlacione a posição da coleta e os contadores/logs da ACL. DNS e reputação automáticos não fazem parte desta alteração. Não modifica regras de firewall ou mitigação.
