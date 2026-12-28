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
do coletor com porta/amostragem fixa. Os três scripts auxiliares foram recuperados integralmente da exportação
posterior de 28/12/2026 e estão em `bin/`. A sintaxe Python e Bash foi
validada localmente. A ativação na frota ainda requer validação.

Validar os modelos com systemd e testes de instalação/upgrade antes de
integrar ao provisionador. Nenhuma operação de reset de histórico incluída.

## Scripts auxiliares recuperados

- Cache RAM Huawei: limite de 192 MiB, reserva de 2 GiB de memória, arquivos fechados; wrapper exige manifesto idêntico e usa disco como fallback.
- Retenção complementar: lotes limitados, `--check` somente leitura, política de 7 dias para tabelas analíticas específicas e 16 dias para checkpoints. Não ativar por padrão nem modificar retenção de outros provedores. Não inclui registros de atribuição CGNAT.
- Os modelos do cache usam `orbymon-admin` e `orbymon`. Verificar usuários, ACL, diretórios e binário antes de ativar; não aplicar a topologia Huawei em servidores sem essa fonte.
