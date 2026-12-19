# Telegram — evidências de contatos C2/botnet

## Problema observado

Em 18/12/2026, mensagens de encerramento mostravam `Ataque encerrado`,
`0 b/s · 0 pps` e duração fictícia de um minuto para eventos C2 de
`botnet.cl`. O detector `threat_intel.py` persiste intencionalmente
`pps=0` e `mbps=0` nesses eventos: **não são métricas de taxa**. Os
campos `details.fluxos` e `details.bytes` contêm a evidência amostrada.

## Comportamento corrigido

- Abertura: **Contato suspeito com destino listado como C2/botnet**.
  Exibe o IP remoto, protocolo, eventual porta efetivamente observada,
  nome da lista, número de registros de fluxo e bytes **estimados**.
- Se `remote_port=0`, diz que a porta observada está indisponível.
  `details.porta_listada` é apenas uma característica do indicador
  externo, não comprova a porta observada no fluxo.
- Se o campo de assinante repete o IP público do pool, não o rotula como
  assinante privado confirmado.
- Lembrete: **Nova observação de contato suspeito C2/botnet**.
- Fechamento: **Observação C2 sem novas detecções**; não informa pico
  artificialmente zero nem duração falsa de ataque.
- Correspondência com lista externa é **suspeita**, não comprovação de
  infecção ou abuso.

## Alinhamento do dashboard C2 e testes

- O dashboard C2 passa a separar **porta observada** no fluxo NetStream
  de **porta do indicador** da lista; porta zero passa a ser nula/indisponível.
- A coluna de IP privado não atribui o próprio endereço público como assinante.
- O texto do painel deixa de presumir infecção a partir da lista.
- O inventário de dashboards dos testes foi atualizado para **16**,
  incluindo `orbyflow-cgnat-portas-observadas.json`, já presente no
  provisionamento condicional CGNAT do servidor. Nenhum painel é removido.
- O JSON `grafana/dashboards/orbyflow-c2-botnets.json` foi sincronizado
  com o gerador `grafana/build_c2.py`. Depois da homologação, provisionar
  os dashboards no momento apropriado da janela de atualização.

Nenhum limite de detecção, regra de flood/scan, cálculo de CGNAT,
coletor, roteador, base de dados ou esquema SQL é modificado. O tipo C2
em incidentes existentes é reconhecido pelo prefixo estável
`C2/botnet:` gravado pelo produtor, dispensando migração.

## Testes antes da implantação

```bash
cd /opt/orbymon
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_notify_telegram.py' -v
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p 'test_threat_intel.py' -v
```

Os testes automatizados normais são executados no GitHub Actions em
Python 3.10, 3.12 e 3.13. Não ativar `ORBYMON_TEST_DB=1` em produção:
os testes de integração do MariaDB alteram registros existentes.

## Implantação controlada (depois de aprovar/mesclar o PR)

1. Confirmar `git status --short` e a versão instalada.
2. Atualizar `main` com `git pull --ff-only origin main`, somente se
   não houver alterações locais conflitantes e a versão pretendida estiver aprovada.
3. Executar os dois conjuntos de testes unitários acima.
4. Não é necessário reiniciar MariaDB, ClickHouse, Huawei, A10 nem os
   coletores: o timer `orbymon-telegram.timer` carregará o código
   Python atualizado na próxima execução.
5. Validar `journalctl -u orbymon-telegram.service --since '-15 minutes'`
   e as próximas notificações C2, preservando os alertas de flood/scan.

A mesma versão aprovada poderá ser aplicada gradualmente aos demais
servidores, validando os respectivos testes e timers após cada atualização.
