# Compatibilidade inicial nfdump 1.8.1

Em 1.8.x a opção -t seleciona arquivos por timeslot do nome. Em 1.7.11 o
código original filtrava registros com first > início e last < fim. A
consulta de portas públicas preserva a semântica estrita nas duas versões,
selecionando arquivos por mtime UTC como antes e usando o filtro explícito
somente no leitor 1.8+. O leitor 1.7 mantém -t. TZ=UTC é definido pelo
executor. Não se trata de mudança de janela para fluxos sobrepostos.

Não ativa 1.8, não muda coletor, binários, cache, bancos ou retenção. Ainda
requer comparação real de CSV customizado, estatísticas, filtros temporais,
JSON e arquivos V3 de teste, antes de habilitar o leitor e o coletor na frota.
Versão candidata: tag v1.8.1, commit 476a4a727a2a74868841c3fa7c02663222246d5c.
