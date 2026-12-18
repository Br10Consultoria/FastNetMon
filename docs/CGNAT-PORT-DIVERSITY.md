# OrbyFlow — portas públicas observadas por IP privado (Huawei / NETMAP)

## Finalidade e limites

O módulo conta as **portas públicas de origem distintas observadas nos fluxos NetStream
amostrados**, em janelas fechadas de **cinco minutos**, identificando o IP privado
**candidato** via NETMAP válido. Compara a contagem com o tamanho da faixa TCP/UDP
atribuída àquele IP privado, naquela versão de NETMAP.

**Não representa sessões NAT simultaneamente ativas, ocupação real de portas, exaustão
de tabelas nem falha de novas conexões**. Portas podem ser reutilizadas várias vezes na
janela. Para determinar consumo real do CGNAT, integrar contador de sessões NAT do
equipamento (A10/Hillstone/MikroTik). Nunca chamar a métrica de “portas em uso”.

- A coleta é reaproveitada do `orbymon-cgnat-outbound.service` com `cgnat_live`
  (timer de 1 minuto), mas a nova tabela recebe apenas janelas terminadas em
  minutos múltiplos de cinco para controlar crescimento. **Não há segundo leitor
  de nfcapd**, SNMP ou alteração de roteador.
- Apenas faces Huawei com `role=post_nat` e um mapeamento único de IP/porta/protocolo
  durante toda a duração do fluxo.
- O cálculo exige arquivos de janela/margem completos e NETMAP vigente.
- Se exceder 3.500 grupos ou 120.000 chaves de portas, a amostra da janela não
  é publicada (não se usa ranking parcial como se fosse completo).
- Retenção de sete dias em `orbymon_private.orby_cgnat_port_activity`. O Grafana
  acessa somente a view restrita `orbymon.orby_cgnat_port_activity_view`.
- A única ação é registrar métrica e notificar (se ativado). Sem bloqueio, BGP,
  Firewall, Radius, NAT ou mitigação automática.

## Instalação

Atualize a `main` e execute os testes antes de executar os instaladores:

```bash
cd /opt/orbymon
git pull --ff-only origin main
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_cgnat_port_activity.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_cgnat_private.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_botnet_cl_notify.py' -v
```

Com os testes `OK`:

```bash
bash scripts/setup-cgnat-outbound.sh
bash scripts/deploy-live-dashboards.sh
systemctl restart orbymon-admin.service
# O histórico novo só aparece após a próxima janela UTC alinhada em 5 min.
systemctl start orbymon-cgnat-outbound.service
journalctl -u orbymon-cgnat-outbound.service -n 40 --no-pager
mariadb orbymon -e "SELECT COUNT(*) FROM orby_cgnat_port_activity_view;"
```

Painel: **CGNAT - Portas observadas por IP privado (Huawei/NETMAP)**,
separado do dashboard A10 de contagens reais de NAT.

Consulta:
```sql
SELECT bucket_end,private_ip,public_ip,protocol,distinct_ports,allocated_ports,
       observed_pct,flow_records
FROM orby_cgnat_port_activity_view ORDER BY bucket_end DESC,observed_pct DESC
LIMIT 20;
```

## Avisos Telegram (opt-in, desligados por padrão)

**Telegram > Investigação passiva**: marque `Alta diversidade de portas públicas
observadas por IP privado` após comparar a série com o seu baseline.

Valores padrão: pelo menos 300 portas distintas e 80% da faixa NETMAP em uma
janela de cinco minutos. O painel permite ajustar o percentual (70–100%) e o
número mínimo de portas (100–10.000). Nenhum deles mede esgotamento real.

O timer `orbymon-cgnat-notify.timer` existente usa o mesmo bot/chats e envia
no máximo cinco avisos por execução, com intervalo mínimo de 60 min e atividade
nova por IP privado/público/protocolo. O estado de envio é separado, em
`orby_cgnat_port_notify_state`. Nenhum alerta antigo será disparado em massa:
somente última janela com no máximo 12 min de idade.

A integração C2 foi ajustada também para enviar **uma mensagem por IP privado**,
mostrando até seis destinos/famílias, com intervalo mínimo de 60 minutos por chat
e evidência nova. A mudança não modifica o histórico C2 anterior e usa o
marcador `c2-netmap-v2` para diferenciar o novo agrupamento.
