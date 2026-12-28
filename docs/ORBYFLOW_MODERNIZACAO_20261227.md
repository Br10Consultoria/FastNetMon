# Modernização OrbyFlow — 27/12/2026

Branch de validação da frota; **não é uma versão liberada**. Código recuperado do
commit local 0ef0d24 (38 arquivos). Na máquina de referência, 1017 testes foram
executados, 39 ignorados, sem falhas. Esse resultado não valida a instalação nova.

## Migrações

O instalador e o atualizador chamam `scripts/setup-flow-integrity.sh`. O script
verifica o endpoint MariaDB do pipeline, cria/completa as duas outboxes, aplica
grants mínimos e, quando há credencial administrativa ClickHouse, aplica DDL
aditiva de tokens. Não muda retenção, não apaga registros, não reinicia bancos e
não habilita os novos backends. Lotes antigos mantêm a versão original; uma
entrega antiga não se torna verificada por migração.

## Pendências antes da liberação

- Validar as migrações em banco vazio, banco existente, instalação sem ClickHouse
  e servidores com configurações distintas.
- Empacotar os drop-ins e timers certificados, cache auxiliar de arquivos,
  política de retenção das outboxes entregues, permissões das credenciais e
  diretórios temporários, sem copiar caminhos de discos ou endereços específicos.
- Validar nfdump/nfcapd 1.7.11 (versão de referência) e procedimento controlado de
  atualização MariaDB 11.4, sem downgrade automático ou DDL pesada na frota.
- Conferir pipeline com histórico anterior, entregas pendentes, fallback,
  credenciais somente leitura, formatos dos arquivos e amostragem próprios.
- Não habilitar mitigação nem alterar topologia ou regras por padrão.

A limpeza de histórico de um servidor é independente da atualização de software.
Não incluir reset, truncamento ou exclusão de registros CGNAT no atualizador.
