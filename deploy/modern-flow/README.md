# Modelos de execução da modernização Huawei

Modelos recuperados da exportação do servidor de referência e sanitizados.
Não instalar o diretório inteiro por cópia cega. Estes modelos são candidatos
para o futuro provisionador: **ainda não são ativados automaticamente**.

- `96-outbox.conf`: ativar somente após migração SQL/ClickHouse, confirmação
  das credenciais de escrita e fila legada verificada. Preserva serviço base.
- `97-shared-decode.conf`: criar o tmpfiles correspondente antes de habilitar.
- `91-query-result-cache.conf` / `92-query-slots.conf`: cache de consultas e
  limites de concorrência no serviço administrativo.
- `98-f2-investigation.conf`: credencial local de leitura; não incluir seu
  conteúdo no repositório.
- Shadow, certificados e timers: preservar os estados de ativação dos
  detectores oficiais. Não ligar detector desabilitado. Confirmar coleta
  Huawei de 30 segundos, alinhamento UTC, timezone do coletor e cobertura V2.
- `orbymon-f2-coverage`: verificação periódica, não é mitigação.

O timezone da VM de referência não deve ser imposto à frota. Os leitores
de certificados usam a conversão para timezone local do processo; validar
que serviços e coletor usam a mesma zona e que arquivos não são ambíguos.

Foram excluídos os overrides de IP do A10, discos, memória e linha ExecStart
do coletor com porta/amostragem fixa. Também faltam os conteúdos de
`orbyflow-cache-pilot.py` e `orbyflow-nfdump-cache-pilot`; a exportação
contém apenas seus nomes. Não substituir por implementação especulativa.

Validar os modelos com systemd e testes de instalação/upgrade antes de
integrar ao provisionador. Nenhuma operação de reset de histórico incluída.
