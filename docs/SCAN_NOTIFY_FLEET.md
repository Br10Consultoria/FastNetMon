# Provisionamento do notificador passivo

Instalador e atualizador passam a preparar o serviço e timer de avisos TCP/UDP ausentes, com schema e grants para a conta real do pipeline. Unidades existentes, mascaradas, configurações Telegram e estados de deduplicação são preservados. Não é necessário reinstalar o produto.

Na primeira atualização a partir de versão anterior, o atualizador antigo pode não executar a nova etapa; rode explicitamente após a atualização:

    sudo bash /opt/orbymon/scripts/setup-scan-notify.sh --prepare

O timer recém-instalado permanece desabilitado. Flags no telegram.env não são autorização para ligar um timer que estava ausente. Operador deve revisar a política e optar pela ativação; não enviar mensagens de teste automaticamente. O notificador continua separado da mitigação. A tela Status agora mostra timers de detecção e métricas próprias dos contatos C2.

Este provisionamento não automatiza ainda todos os componentes avançados de deploy/modern-flow nem atualizações de versão dos bancos e nfdump.
