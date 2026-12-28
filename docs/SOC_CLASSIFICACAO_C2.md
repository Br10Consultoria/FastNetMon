# Classificação conservadora de contatos C2 / reputação

O F4 cruza NetStream amostrado com indicadores de IP. O resultado é um
contato observado, não diagnóstico de infecção nem comprovação de ataque.
A partir desta versão, novos eventos legados de C2/reputação (quando
habilitada) permanecem em orby_attack_events com severidade warning.
Os hits e todos os indicadores originais continuam disponíveis.

O JSON de detalhes registra situação da porta (não preservada, indicador
sem porta, divergente ou correspondente), portas dos indicadores e
recorrência temporal dentro da janela consultada. Correspondência de porta
não valida protocolo do indicador, pois o índice atual não o preserva.
Recorrência não prova continuidade de sessão nem sensor independente.
Não promovemos high/critical até haver política de corroboracão validada.

O identificador diário por origem observada/destino é preservado; o primeiro
evento do dia guarda a evidência da sua janela. A tabela de hits continua
acumulando observações; eventos históricos não são reclassificados nem
reenviados. Escopo dedicated não prova titularidade de endereço de parceiro.

A configuração existente de Telegram continua válida: C2 legado opt-in,
filtro mínimo de severidade (high por padrão), e correlações NETMAP
separadas. Nenhum bloqueio, mitigação, BGP ou regra de coleta alterados.
