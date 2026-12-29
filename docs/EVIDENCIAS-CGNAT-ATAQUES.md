# Interpretação das detecções e evidências CGNAT

## Fontes diferentes no painel

- `orby_attack_events`: toda detecção de fluxo, filtro ou NAT (sinal). **Não confirma por si só um ataque**.
- `orby_attack_analysis`: análise complementar com vetor/ASN/portas a partir dos arquivos NetFlow da janela. O processador automático só busca `detection='flow'`, nas últimas 6 h por padrão; filtros e NAT são mostrados como evidências separadas.
- Se os arquivos nfcapd da janela sumiram, não se consegue reconstruir vetor e ASN retroativamente. Nenhum campo sem evidência é inventado.
- `orby_filter_rule_state`: último minuto avaliado, taxa e estado **atual**. `orby_filter_incidents`: último incidente, que pode ser de uma data antiga.
- Pontuação de cliente é apenas **heurística**: ataque originado 3, C2 5, reputação 1, NAT 0 (somente contexto operacional). Não representa grau de culpabilidade nem certeza de botnet.

## Excesso de portas CGNAT não é ataque confirmado

O receptor A10 conta eventos de alocação e liberação sem amostragem. A cada minuto, mantém também uma estimativa dos mapeamentos abertos por IP privado do assinante.

Cada regra NAT é avaliada sobre os `consecutive_minutes` da configuração `/etc/orbymon/bidir.json` (1–5). Todos os minutos precisam ter medição e atingir todos os limiares configurados na regra: `min_allocs_per_min` (alocações novas/min) e/ou `min_active_ports` (mapeamentos abertos estimados).

O valor de `active_ports` usa o estado em memória no momento do fechamento do minuto, podendo sofrer diferença temporal; sessões antigas pré-inicialização não podem ser reconstruídas integralmente. Se o A10 perder syslog, as contagens ficam incompletas. Após o evento, o detector aguarda `cooldown_minutes` para não duplicar avisos.

Eventos NAT novos incluem em `details`:

- `thresholds`: limites efetivamente configurados no momento de avaliação (regras NAT não usam o limite dinâmico dos fluxos).
- `minute_samples`: minuto UTC, alocações, liberações e portas abertas estimadas que justificaram o disparo.
- `allocs_per_min` e `active_ports`: picos na janela, não somas. `minutes`: tamanho da janela.
- `top_portas` e `public_ips`, quando presentes: enriquecimento via NetFlow **amostrado**, não auditoria exata de conexões.

Os eventos antigos não recebem novas evidências retroativamente. Na tela Grafana **Análise de ataques**, a tabela de ocorrências usa `orby_attack_events` como base para mostrar inclusive registros que não passaram pelo analisador. A tabela seguinte apresenta os contadores NAT que justificaram os disparos.

## O que faz o calibrador

O timer `orbymon-calibrate.timer` executa às 05h17 um relatório da janela de 24 h e, quando há dados, grava linha de base por hora em `orby_baseline`. **Não aplica automaticamente a proposta de limites fixos em `/etc/orbymon/bidir.json`.**

A proposta para fluxos usa percentil 99,9 × fator (padrão 2), com pisos 1000 pps e 10 Mbps, limitado a [metade, 4×] do atual por aplicação. Para NAT, utiliza percentil 99,9 dos contadores de alocação/min e portas abertas dos assinantes, com pisos 1000 alocações/min e 2000 portas. Os mesmos limites de uma rodada se aplicam ao conjunto, não são personalizados automaticamente por assinante.

Para a linha de base horária influenciar o detector F4, `dynamic_thresholds.enabled` precisa estar ligado. O padrão exige ao menos 3 dias válidos por tipo de dia/hora; finais de semana e dias úteis são contabilizados separadamente. Limites NAT não são dinamizados por essa funcionalidade.

O relatório ficar em execução por três dias **não prova** que a proposta foi aplicada nem que houve três dias válidos de dados. Um reset de históricos também reinicia `orby_baseline`, embora arquivos antigos de relatórios possam permanecer no disco.

## Verificações no servidor

Veja a configuração sem exibir tokens:

    sudo python3 - <<'PY'
    import json
    c=json.load(open('/etc/orbymon/bidir.json'))
    print('F4 ativo:',c['enabled'],'dinâmico:',c.get('dynamic_thresholds'))
    print('settle_minutes:',c['settle_minutes'],'cooldown_minutes:',c['cooldown_minutes'])
    for r in c['nat_rules']:
        print(r['name'],'ativo=',r['enabled'],'janela=',r['consecutive_minutes'],'limites=',{k:r[k] for k in ('min_allocs_per_min','min_active_ports') if k in r})
    PY

    sudo mariadb orbymon -e "SELECT detection,rule_name,COUNT(*) qtd,MIN(event_time) primeiro,MAX(event_time) ultimo FROM orby_attack_events GROUP BY detection,rule_name ORDER BY ultimo DESC LIMIT 20;"
    sudo mariadb orbymon -e "SELECT COUNT(*) eventos, SUM(a.event_id IS NOT NULL) com_analise FROM orby_attack_events e LEFT JOIN orby_attack_analysis a ON a.event_id=e.event_id WHERE e.event_time>=UTC_TIMESTAMP()-INTERVAL 1 DAY;"
    sudo mariadb orbymon -e "SELECT MAX(last_day) data_mais_recente,MIN(days) minimo_dias,MAX(days) maximo_dias,COUNT(*) faixas FROM orby_baseline;"
    sudo journalctl -u orbymon-attack-analysis.service -n 30 --no-pager
    sudo journalctl -u orbymon-calibrate.service -n 30 --no-pager

Interpretar as taxas NetFlow à luz do fator de amostragem configurado no Huawei, e verificar o nfdump instalado. Nenhuma estimativa NetFlow deve ser apresentada como medição direta do A10.

## Critérios combinados no F4

Em **Ocorrências de segurança**, a consulta padrão exclui os registros de capacidade NAT. Selecione **Capacidade NAT** para consultá-los ou **Todas as ocorrências** para incluir o histórico operacional junto às detecções. O CSV segue a seleção. O ranking do Grafana e o resumo semanal preservam a contagem de NAT como contexto, sem pontuá-la. Um IP que só tem eventos NAT fica fora do ranking. Os alertas de capacidade continuam disponíveis.

A opção **F4 · critérios combinados por 2 min ou mais** exige que o evento tenha pelo menos dois limites satisfeitos juntos em cada minuto da janela, na mesma chave de agregação da regra. Os novos eventos F4 registram esses critérios em `details.matched_limits`. Os picos de eventos antigos não permitem provar simultaneidade. O filtro não reclassifica nem apaga esses registros.

Por exemplo, uma regra TCP de saída pode exigir taxa de pacotes, diversidade de destinos e proporção de SYN durante dois minutos consecutivos. Apenas o número da porta, o volume de alocações ou o IP compartilhado não justificam atribuição de abuso. A agregação F4 é distinta do alarme de filtro Telnet. Neste último, a origem com maior taxa pode mudar entre minutos. Correlacione destinos e origem antes de atribuir atividade a um assinante.

## IPs observados na borda Huawei

Em **Tráfego por portas**, selecione período UTC, sentido, protocolo, tipo e família de cada ponta. A combinação de origem privada e destino público seleciona apenas registros que satisfazem ambos os filtros. A classe pública é uma classificação por prefixo e não verifica anúncio BGP. A faixa compartilhada RFC 6598 fica separada das redes privadas RFC 1918 e ULA. Endereços de documentação, multicast, link-local e outras reservas ficam em especiais.

O CSV de evidências preserva os grupos e acrescenta as classes. O CSV de IPs únicos soma registros por endereço da ponta escolhida, inclusive os grupos fora dos 500 exibidos. Mais de 5.000 grupos exigem refinar a consulta. Para valores inválidos use o CSV de evidências. A exportação refaz a consulta e pode refletir dados recebidos depois da exibição.

No Grafana, os seletores de tipo e família se aplicam aos seis gráficos e rankings de tráfego de **Portas, scans e investigação**. Os rankings continuam limitados a 100 IPs por volume agrupados por IP e ASN. Achados de scan e cobertura usam outras fontes. Para a lista única use o Admin. A consulta usa a posição de observação do exportador, sem consultar mapeamentos de assinantes.
