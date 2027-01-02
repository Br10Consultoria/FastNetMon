# Simulação de persistência por origem na regra 39

Complemento para o piloto Huawei com observador SOC já instalado, MariaDB local, Grafana provisionado e nfdump 1.7.11 e 1.8.1. Use apenas o instalador abaixo no clone de main. Ele mantém a versão existente do coletor, as regras e os canais de notificação. O monitor consulta arquivos locais e o socket A10 quando disponível. Não dispara alertas nem bloqueios.

## Instalação como root

Na raiz do clone conferido, com o observador ativo, execute

```bash
set -e
PY=/opt/orbymon/.venv/bin/python
"$PY" -IBu scripts/pilot-rule39.py check
systemd-run --unit=orbyflow-rule39-install --collect -p WorkingDirectory="$PWD" \
  -p Nice=15 -p MemoryMax=384M "$PY" -IBu "$PWD/scripts/pilot-rule39.py" apply
```

A criação da unidade inicia o trabalho em segundo plano. Para confirmar o resultado e consultar os ciclos depois de cinco a dez minutos, execute

```bash
journalctl -u orbyflow-rule39-install.service -n 50 --no-pager -o cat
systemctl is-active orbyflow-rule39-shadow.timer orbyflow-soc-observer.service
journalctl -u orbyflow-rule39-shadow.service -n 20 --no-pager -o cat
/opt/orbymon/.venv/bin/python -IBu /usr/local/lib/orbyflow-rule39-v1/pilot-rule39.py report
```

O instalador cria duas tabelas auxiliares no banco orbymon, concede SELECT nelas à conta existente do Grafana e publica o painel **SOC • Persistência Telnet e IoT** em `/d/orbyflow-regra39`. Procure no catálogo depois da atualização do provisionamento. O nome e a expressão da regra vêm do piloto, e o instalador exige a expressão, o sentido e os critérios previstos. O script recusa sobrescrever uma instalação anterior.

## Como avaliar

- Os quatro cartões e a tabela histórica usam os 14 horários UTC fornecidos pelo piloto. São casos selecionados por já terem uma marca SOC. Meça a fração com mesma origem entre os casos reproduzidos. A amostra sozinha não mede falso positivo, sensibilidade ou infecção.
- Para cada minuto, o monitor compara os registros de dois arquivos nos dois leitores. Soma os pacotes por IP de origem, divide por 60 e exige mais de 200 PPS nos três minutos, sem multiplicar novamente pela amostragem. Uma origem pode persistir mesmo sem liderar. O SOC marca o terceiro minuto global acima do limite. A comparação verifica também o minuto anterior. Um início individual conta uma vez enquanto a mesma origem segue acima do limite.
- Com arquivos ausentes, leitura inválida, divergência entre leitores ou marca não reproduzida, trate a comparação como inconclusiva. A ausência do minuto anterior pode deixar a persistência conhecida e o início indeterminado. O perfil atual é usado na reprodução. Mudanças de escopo podem afetar janelas antigas.
- A cada cinco minutos, a simulação usa até dez minutos ainda pendentes entre os ciclos com paridade 18/18 registrados nos últimos 40 minutos. Interrupções longas podem deixar lacunas. O acompanhamento depende do observador ativo. Compare os minutos válidos com a duração do intervalo. A recorrência e as evidências seguem o período selecionado, incluindo casos históricos no período. A retenção dos dados contínuos é de 14 dias, com limpeza durante as coletas. Os 14 casos ficam separados.
- Só as 20 origens persistentes de maior pico por janela recebem detalhes. A prioridade experimental exige IP explicitamente dedicado, ao menos 20 destinos externos distintos no conjunto e dois por minuto. ACK reverso com tupla correspondente até 180 segundos após o fim observado, dentro dos três minutos, indica retorno potencial. Campo vazio indica consulta indisponível. A amostragem pode omitir respostas.
- Para pools, comparam-se até 128 chaves de IP, porta de origem, TCP e horário por origem, no fim observado e no bloco de cinco segundos. A tabela NAT local usa tolerância temporal e pode já ter expirado. Mesmo concordância não confirma autoria. A chave de pseudonimização fica em /usr/local/lib/orbyflow-rule39-v1/key com modo 0600. Preserve-a e restrinja acesso aos relatórios.

## Retomar ou suspender

Se a instalação copiou os arquivos e a chave e falhou durante a leitura, confira o journal e corrija a causa. Para repetir janelas históricas com falha de leitura e habilitar a agenda, execute

```bash
/opt/orbymon/.venv/bin/python -IBu /usr/local/lib/orbyflow-rule39-v1/pilot-rule39.py replay
```

Para suspender apenas a simulação e preservar as evidências, execute

```bash
systemctl disable --now orbyflow-rule39-shadow.timer
systemctl stop orbyflow-rule39-shadow.service
```
