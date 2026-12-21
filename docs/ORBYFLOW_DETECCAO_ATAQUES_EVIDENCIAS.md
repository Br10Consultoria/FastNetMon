# Critérios de evidência para ataques — OrbyFlow Huawei/NetStream + A10

**Objetivo operacional:** investigar padrões e enviar alertas Telegram de alto nível de
confiança, com informações rastreáveis. **Não ativar mitigação.**

## Métricas e proveniência obrigatórias

Cada detecção deve registrar:
- Janela UTC de início/fim e duração efetiva em segundos; horário de coleta,
  atraso, quantidade de arquivos e lacunas na cobertura.
- Fonte (NetStream/IPFIX, nfdump, MariaDB/F2, ClickHouse/F4), equipamento,
  interface/ifIndex, sentido e redes protegidas realmente atingidas.
- Pacotes, bytes e registros/fluxos separados, com unidades explícitas:
  `PPS = pacotes / duração_observada_s`,
  `bps = 8 × bytes / duração_observada_s`,
  `fluxos/s = fluxos / duração_observada_s`.
  Quando coletor indica amostragem, registrar fator e se os contadores
  já estão expandidos: **não expandir duas vezes** nem interpretar registros
  amostrados como sessões estabelecidas.
- Alvo(s), origens únicas, destinos únicos, portas únicas, razão entre
  bytes/pacotes, taxa de conexão estimada **quando inferível**, e evolução
  por janelas fechadas. Agrupar pela dimensão correta (IP privado/público,
  IP de destino, /24, porta, direção), sem somar as duas faces da coleta.
- Se a fonte não contém o campo necessário, marcar *não disponível*
  em vez de usar valor 0 ou inferir indevidamente.

## Flags TCP e classificação

**Limitação crítica:** no NetFlow/IPFIX/nfdump, o campo `flags` muitas vezes
representa a combinação de flags observadas **ao longo do fluxo**, não o
número de pacotes com SYN, ACK, SYN+ACK ou RST. Por isso:
- Não usar `pacotes do fluxo com flags SYN` como se fossem SYN pps.
- Não concluir reflexo de SYN+ACK nem ACK flood somente por flags agregadas.
- Se não houver contagem de pacotes por tipo de flag na fonte, exibir
  *fluxos/bytes/pacotes de fluxos com flags*, explicitando a limitação.
- Vetores como SYN flood, ACK flood, TCP reflection, UDP flood e varredura
  precisam de corroboradores (taxa + anomalia histórica + diversidade
  de destinos/origens + direção + persistência, quando disponíveis).
  `stats_of()/classify()` em `attack_analysis.py` hoje sugere nomes de vetores;
  **não deve ser interpretado isoladamente como prova de ataque**.

## Regras e níveis

1. **Observação:** qualquer indicador isolado (porta, ASN, país, IOC,
   volume total, grupo de destinos). Disponível no painel e filtros salvos.
   Não é alerta de ataque.
2. **Suspeita fundamentada:** ao menos uma anomalia sobre baseline
   comparável, evidência de distribuição e cobertura adequada.
   Preservar os fatores observados e as explicações; não enviar mensagem
   Telegram com a palavra *ataque confirmado*.
3. **Alta confiança para notificar:** corroborar em múltiplas
   janelas fechadas, pelo menos duas famílias independentes de evidência
   disponíveis na fonte (ex.: aumento persistente de PPS/bps e crescimento
   anômalo de alvos/portas/IPs, comparado com baseline),
   excluir comportamentos esperados de CDN/QUIC/backup/trânsito e exigir
   cobertura de coleta e classificação da direção. A decisão e a
   pontuação devem ser auditáveis e passíveis de revisão.
   **NetFlow não comprova indisponibilidade da vítima**; reservar
   *confirmado* para evidências adicionais de impacto/host/serviço.
4. **Dados insuficientes:** ausência de janelas, atraso, amostragem
   desconhecida, duplicidade de faces, estatísticas incompletas.
   Não disparar alarmes falsamente precisos.

Não definir valores PPS/BPS/destinos genéricos como verdade para toda
a rede. Gerar baseline por origem de tráfego, prefixo, hora/dia e
serviço, com robustez contra picos e dias anormais, além de piso
operacional configurável e histerese (entrada/saída). Ensaiar primeiro
com histórico real e **modo observação/dry-run**.

## Telegram

- Enviar apenas ocorrência nova e significativa com **evidências**:
  período, direção, redes, alvo(s), protocolo, taxa observada e pico,
  baseline e desvio, fluxos/s e/ou fluxos/min, diversidade, contadores
  da amostragem, critérios acionados e link para investigação.
- Deduplicar por impressão estável de incidente (rede + sentido + vetor
  + alvo/grupo + janela de início), com estado persistente.
  Sem repetição periódica automática de IOC/reputação.
- Indicar *suspeita de ataque — alta confiança* até validação de impacto.
  Não atribuir cliente CGNAT sem correspondência exata da tradução A10.
- Não introduzir BGP, ACL, bloqueio automático ou alterações ao NE8000/A10.

## Auditoria técnica da implementação existente

- `scan_watch.py` / `udp_watch.py`: indicam candidatos por número de
  pares/destinos/portas; registros F2 não equivalem a conexões nem
  oferecem flags TCP, PPS ou volume por candidato.
- `notify_scans.py`: notificação passiva é opt-in e rotulada
  explicitamente como *possível scan*, não como ataque comprovado.
- `filter_rules.py`: já suporta condições combinadas e histórico,
  com métricas mbps/pps/flows/bpp; validar especialmente a unidade
  de `flows` e janelas comparáveis.
- `attack_analysis.py`: categoriza vetores a partir de flags de fluxo
  e participações, portanto deve passar por revisão de semântica
  **antes de declarar SYN/ACK flood comprovado**.

## Testes necessários antes de Telegram de alta confiança

- Série sem ataque (CDN UDP/443, vídeo, backups e bursts normais):
  zero alertas, apesar de picos ocasionais.
- SYN e SYN+ACK com flags agregadas do fluxo: não contabilizar os
  pacotes totais como SYN/SYN+ACK; não declarar reflexão sem evidência.
- Ataque recebido/originado em múltiplas janelas, taxa elevada,
  diversidade observada e baseline válido: exatamente uma abertura.
- Recuperação: estado encerrado sem falsos reavisos; remessa Telegram
  falha/retry sem duplicação de entregas bem-sucedidas.
- Janelas ausentes ou amostragem incerta: *dados insuficientes*,
  não "sem ataque" nem taxa 0.
- CGNAT: IP público vs privado sem vinculação por coincidência de IP/tempo;
  só mapear assinante quando evidência NAT do A10 permitir.
- Validação em worktree isolado, replay histórico e modo dry-run
  antes de qualquer atualização de serviço/notificador.
