# Homologação da interface no piloto fb35af2

Use uma cópia limpa da branch de homologação, com histórico que inclua
fb35af2 e 4b10611. Guarde o diretório como root. Salve os formulários em
edição antes de aplicar ou reverter. Cada operação reinicia o Admin.

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui.py check
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui.py apply
```

O script exige o observador ativo e compara os arquivos da base com o disco.
Monta um pacote somente leitura no espaço de nomes do Admin. O complemento
95-orbyflow-ui.conf permanece após reinicialização. A instalação em
/opt/orbymon continua na versão anterior para os demais serviços.
Os arquivos de painéis existentes são atualizados preservando fontes,
bordas e links. O Grafana normalmente relê os arquivos em 30 segundos.

1. Confira login e 2FA. Em /trafego-portas selecione o tipo e a família de
   origem e destino. Compare os CSVs de IPs com as evidências da mesma janela.
2. Em /ataques confira a seleção padrão e depois Capacidade NAT. Os critérios
   combinados dependem de eventos com matched_limits. O detector antigo
   continua ativo, sem reconstrução de eventos, mudanças no Telegram ou nas
   rotinas semanais.
3. Em Portas, scans e investigação confira os seis painéis de tráfego.
   Os sete painéis de detecção e cobertura mantêm seus filtros anteriores.
4. Confirme a continuidade dos ciclos no journal de orbyflow-soc-observer.

## Reversão

Antes da atualização geral, execute na mesma cópia como root

```bash
/opt/orbymon/.venv/bin/python -IB scripts/pilot-ui.py rollback
```

A reversão remove o complemento e recupera os JSONs anteriores.
Arquivos editados depois da publicação precisam de conferência manual.
Guarde /root/orbyflow-ui-4b10611-backup e /opt/orbyflow-ui-4b10611
para inspeção. A publicação é de uso único. Em caso de erro confira a saída,
o login e o estado do Admin antes de novas intervenções.
