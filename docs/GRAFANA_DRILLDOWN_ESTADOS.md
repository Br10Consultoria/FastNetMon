# Portas, scans e investigação — clareza de estados e navegação

Entrega complementar da etapa RR Flow (somente visualização e investigação,
nenhuma ação BGP, firewall, NAT ou mitigação).

## Sem candidatos não é sem coleta

O dashboard Huawei passa a incluir o painel **Estado dos detectores
TCP/UDP — global, sem filtros**. Exibe duas linhas para o intervalo de
tempo do Grafana, com estados distintos:

- **Sem janela processada**: não há cobertura do detector no intervalo.
- **Janelas processadas — sem sinais**: detector executou, não gerou
  candidatos segundo a política ativa (não prova ausência de ataques).
- **Janelas processadas — com sinais**: há candidatos para investigar
  (não significa ataque confirmado).

Erros SQL continuam sendo erros de painel, nunca convertidos
silenciosamente em "sem candidatos". Os painéis de candidatos filtrados
podem continuar mostrando "No data" se não houver achados correspondentes.
O estado global distingue esse caso da ausência de janelas.

Na amostra 20/12/2026, `orby_udp_windows` possuía 10 janelas recentes,
`signals=0` e observações muito baixas: portanto, a ausência de
candidatos UDP é compatível com a política de detecção e não justifica
alterar thresholds ou adicionar alertas.

## Do ranking Grafana para a Análise avançada

Os rankings de **portas destino**, **IPs origem** e **IPs destino**
possuem o link "Preparar investigação no Admin" quando o URL
administrativo HTTPS foi fornecido na publicação dos dashboards.

O link envia apenas valores de IP, porta, protocolo e período UTC
(`from_ms` / `to_ms`) usando parâmetros da própria tabela/timepicker.
O servidor valida endereços IP, portas e protocolo e limita a janela
a 24h. Apenas **pré-preenche** o formulário de Análise avançada:
o operador revisa o filtro e clica em Executar. Sem execução automática
do GET. Os limites de retenção e tempo do nfdump seguem vigentes.

Para investigar um pico, selecione o intervalo no gráfico do Grafana,
depois clique no IP ou porta de um ranking para abrir o formulário com
aquela janela preservada.

**A URL administrativa é configurada por servidor**, por exemplo:
`https://HOST_REAL:8443`. Não há URL fixa no repositório,
acesso anônimo, tokens incorporados ao link ou consulta sem login/2FA.

## Grafana gerenciado e atualizações

Dashboards oficiais gerados passam a trazer `editable=false`.
O provisionamento `grafana/provisioning/dashboards/orbymon.yml`
passa a usar `allowUiUpdates: false`. A publicação copia a nova
configuração, com backup da anterior, quando o provider já existe.
Uma **reinicialização do grafana-server planejada** poderá ser necessária
para aplicar o controle do provider; a atualização não reinicia
o serviço automaticamente. Dashboards personalizados devem ser salvos
em outro provider/folder e geridos separadamente.

A Central OrbyFlow omite o link de coleta MikroTik se o respectivo
serviço `orbymon-nfcapd@mikrotik.service` não está ativo.

## Atualização no servidor de homologação

```bash
cd /opt/orbymon
git fetch origin main
git show origin/main:scripts/update-fleet-safe.sh > /tmp/orbyflow-update-fleet.sh
bash -n /tmp/orbyflow-update-fleet.sh
bash /tmp/orbyflow-update-fleet.sh --check
sudo bash /tmp/orbyflow-update-fleet.sh --apply --dashboards \
  --admin-url=https://HOST_REAL:8443
```

O atualizador roda testes completos em worktree isolado antes de
fast-forward, preserva backup das configurações, dashboards e filtros
salvos. Não executar em todos os servidores antes da homologação
do primeiro.

Após publicar, conferir o dashboard no Grafana, o painel de estado
TCP/UDP, o drilldown para IP/porta, e a proteção contra edição.

Diagnóstico de observação, somente leitura:

```sql
SELECT bucket_end, observed_in, observed_out, signals, checked_at
FROM orby_udp_windows
ORDER BY bucket_end DESC LIMIT 10;
```

Testes de regressão no repositório:

```bash
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_analysis_drilldown.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_port_dashboard.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_dashboard_catalog.py' -v
```
