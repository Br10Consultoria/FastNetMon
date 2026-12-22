# SOC — correlacao horaria explicavel no detalhe existente (22/12/2026)

## Escopo
Mostra achados horarios `orby_behavior_findings` **no bloco existente** de
correlacao do detalhe em `/ataques/detalhe`, ao lado do contexto F4,
scan TCP/UDP, BGP e C2. Nao cria dashboard, rota, alerta nem evento.

- Somente leitura; consultas limitadas a janela UTC do incidente acrescida
  da hora de agregacao; maximo 10 achados; timeout SQL de 2s por fonte.
- Compara `direction`, `ip` e `protocol` (quando conhecido).
- A hora observada termina em `bucket_end`, abrangendo o intervalo
  `(bucket_end - 1h, bucket_end]`. A coincidencia de hora **nao garante**
  coincidencia exata de minuto, conexao, origem ou causa.
- Exibe cobertura incompleta quando nao existe janela horaria aplicavel
  ou quando a consulta falha.
- **Nao vincula um IP publico ao `subscriber_ip` privado**. Os achados
  comportamentais operam sobre o IP publico observado; para identificar
  cliente CGNAT, obter protocolo, porta publica e horario UTC e cruzar o
  mapa NAT correto (A10 local ou MikroTik do parceiro), antes de atribuir.
- Compartilhamento de dados NetStream entre os detectores impede alegar
  confirmacao por fontes independentes. `verdict` permanece
  `investigacao_humana`; `corroborated` nao e elevado por achados de
  comportamento; C2/reputacao nao e prova de infeccao.
- Preserva gravacoes, severidades, politica Telegram, timers, mitigacao,
  BNG Huawei, A10 e CGNAT parceiro.

## Estado da rede durante homologacao

Historico 21/12 23h a 22/12 00h UTC: 305 grupos, 4 candidatos:
187.87.201.139/3389 (20 origens; 94 registros amostrados);
45.238.171.6/22 (IP publico de CGNAT estatico de parceiro, 30 remotos);
45.238.170.76/9200 (16 remotos); 45.238.171.120/9200 (13 remotos).
60 registros observados da origem 45.141.233.36 contra o alvo RDP,
mas nenhum resultado NetStream comprova sucesso de login. O operador
acionou responsaveis pelo RDP para limitar acesso aos enderecos necessarios.

## Validar no worktree antes de publicar

    cd /opt/orbymon
    git fetch origin feat/soc-correlacao-comportamental-20261222
    git worktree add --detach /tmp/orbyflow-soc-correlacao FETCH_HEAD
    cd /tmp/orbyflow-soc-correlacao
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest -v tests.test_attack_correlation tests.test_admin_panel
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q

Depois, realizar o preflight do `update-fleet-safe.sh --apply --dashboards`.
Nao habilitar `orbymon-filter-rules.timer` nem alterar Telegram como
parte desta entrega. Manter timer horario existente do comportamento ativo
se ja estiver homologado. `behavior-long` so podera detectar com 6/24
horas completas e configuracoes homogeneas; nao confundir `warming`
com ausencia de varredura.
