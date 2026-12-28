# Alarmes por filtro

Um alarme mede um filtro nfdump **a cada minuto** e abre um **incidente** quando as condições se mantêm.
Serve para o que a detecção por IP não pega bem: tipos de tráfego específicos (amplificação DNS, SYN sem ACK,
SMTP saindo dos pools, SSH para fora), em qualquer sentido.

## Instalação

```bash
cd /opt/orbymon && sudo git pull
sudo bash scripts/setup-filter-rules.sh   # tabelas, 6 modelos (desligados), permissões, timer de 1 min
sudo systemctl restart orbymon-admin
```

A preparação preserva o estado do timer. Em instalação nova, a avaliação periódica aguarda habilitação explícita após a validação das regras. Consulte o [roteiro de homologação](ATUALIZACAO_SOC.md).

Depois, no painel, página **Alarmes**: abra um modelo, clique **Testar** (mede os últimos 30–120 min com os
arquivos reais do nfcapd, sem gravar nada), ajuste os valores até casar só o que interessa e marque **Ligado**.

## Como um alarme é definido

| Campo | O que faz |
|---|---|
| Filtro | Sintaxe nfdump com os atalhos da rede (`@dst_rede`, `@src_pools`, `@assinantes`...). Dá para trazer um filtro salvo da Análise. |
| Condições | Até 4, combinadas por E/OU. Medidas: Mbps, pacotes/s, fluxos por minuto, bytes por pacote. |
| Comparação | `>`, `≥`, `<`, `≤` com valor fixo, ou **acima/abaixo da média** em %, sobre uma janela de 2–120 min do próprio filtro. |
| Minutos seguidos | Quantos minutos casando antes de abrir o incidente (evita picos isolados). |
| Encerrar após | Minutos sem casar até encerrar. Entre o último minuto que casou e o encerramento o incidente fica **resfriando**. |
| Relatório | Top destinos, origens, portas, protocolos ou fluxos completos no momento da abertura. |
| Medir | **o maior IP de destino** (IP atacado), **o maior IP de origem** (IP atacando) ou **a soma** de todo o tráfego do filtro. |
| Sentido | Recebido conta só fluxos que **entraram** por um uplink; originado, só os que **saíram** por um uplink (interfaces de borda da página Rede, `observation_ifindexes`). Ambos: sem restrição. |

### Soma do filtro × maior IP

Até a versão anterior todo alarme media **a soma** do filtro. Com `@dst_rede and proto udp` isso é o UDP que
entra na rede inteira (vários Gbps de QUIC, jogos, DNS...), então um limite de 500 Mbps ficava sempre ultrapassado e
“IP recebendo acima do habitual” comparava o tráfego total da rede, não um IP. Agora o alarme pode medir o **maior
destino** ou a **maior origem** do minuto (`nfdump -s dstip|srcip -n 1`, ordenado pela métrica da 1ª condição) e o
limite vale por IP. Os modelos passam a medir o IP do próprio relatório (destino nos recebidos, origem nos
originados); um alarme criado por você continua medindo a soma até você trocar.

Ao trocar a medida, a média e o habitual recomeçam: os minutos gravados antes eram da soma.

### Linha de limite no Grafana

Cada minuto grava o **limite efetivo** (`orby_filter_rule_samples.threshold`) e o IP medido (`top_key`). Com
condições relativas, o limite é a média (ou o habitual) × fator, e com E vale o maior entre ele e o piso fixo. Sem
linha = ainda não há histórico para a média/habitual, e o alarme não dispara nesse minuto.

“Acima da média” em **%**: 200 = três vezes a média. A média só vale com pelo menos metade da janela de
histórico e nunca dispara sobre média zero. Combine sempre com um piso fixo (E), por exemplo
`Mbps > 20` **E** `Mbps 300% acima da média de 15 min`, para não alarmar sobre tráfego quase nulo.

Os valores são extrapolados pela amostragem configurada (1:2048 no NE8000), como no restante do sistema.
Consequências: **1 pacote amostrado por minuto vira 34 pps** (os valores medidos aparecem em múltiplos de 34,1) e
um pacote de 1500 bytes vira 0,4 Mbps. Limites abaixo de ~100 pps por IP medem ruído. **Fluxos por minuto** contam
registros amostrados, não conexões: uma força bruta SSH de mil tentativas/min quase não gera fluxo amostrado. Para
SSH, SMTP e varreduras use pacotes/s; para assinante atrás do CGNAT, a taxa de alocação de portas do A10 (sem
amostragem) é o sinal mais confiável.

## Ciclo do incidente

1. **aberto** — atingiu os minutos seguidos. Registra um evento em `orby_attack_events`
   (`detection='filter'`, regra “Filtro: nome”), junto com os demais eventos de ataque.
2. **resfriando** — parou de casar, mas ainda dentro do tempo de encerramento. Se voltar a casar, segue o mesmo incidente.
3. **encerrado** — passou o tempo sem casar. Registra duração e pico.

A avaliação periódica opera sem Telegram. Na entrega explícita com `--notify-only` e `--telegram-env`, o intervalo mínimo entre lembretes é definido por `ORBYMON_NOTIFY_REMINDER_MIN`.

O aviso traz: condição, valores do minuto, top N com escopo/pool e, para IP de pool CGNAT, os assinantes
(`100.64.x.x`) vistos no log NAT naquele minuto. Esses dados só vão para o chat privado configurado.

## Operação

- Timer: `orbymon-filter-rules.timer` (segundo :20 de cada minuto). Se o servidor ficar parado, recupera até 15 min.
- Logs: `journalctl -u orbymon-filter-rules -n 30 --no-pager`.
- Filtro inválido não derruba os outros: o erro aparece na lista de alarmes.
- Histórico minuto a minuto por alarme fica `retention_days` (padrão 7); incidentes encerrados, 90 dias.
- Cada execução tem limite de tempo; com muitos alarmes ligados e janelas grandes, prefira filtros específicos.

## Permissões

- Pipeline (`ORBYMON_DB_USER`): lê `orby_filter_rules`, grava estado, amostras e incidentes.
- Painel (`orbymon_admin`): edita só `orby_filter_rules` (auditoria: `alarme_salvo`, `alarme_ligado`, `alarme_excluido`).
