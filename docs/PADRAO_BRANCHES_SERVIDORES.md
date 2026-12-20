# Padrão único de branches e atualização de servidores — OrbyFlow

## Decisão operacional

- **Uma única branch de produção: `main`** do repositório `Br10Consultoria/FastNetMon`.
- Cada servidor usa seu **próprio** `/etc/orbymon/bidir.json`, `cgnat-profiles.json`,
  `pipeline.env`, segredos, interfaces, nomes de POP e políticas locais.
- `feat/*`, `feature/*`, `fix/*`, `pilot-*` são históricos/experimentos,
  **não** alvos de `git pull` em produção. Não apagar nem forçar merge.
- Nenhum script de atualização altera BNG, Huawei, A10, MikroTik, Hillstone,
  RTBH, FlowSpec, firewall, pools CGNAT ou estado de timers.
- Atualização do código pode afetar a **próxima execução** de um timer existente;
  valide com dry-run e monitore logs após publicar.

## Auditoria de branches (20/12/2026)

No GitHub, a auditoria de `main` versus as 66 branches secundárias mostrou:

| Estado | Quantidade | Regra |
| --- | ---: | --- |
| Total incluindo `main` | 67 | `main` é referência canônica |
| Branches secundárias totalmente ancestrais de `main` | 10 | Código já incorporado; preservar histórico |
| Branches com commits exclusivos/divergentes | 56 | **Não** rebase/merge/reset em massa; revisão individual |

Exemplos de branches com diferenças exclusivas:
`feature/c2-a10-per-provider-export-20261219` (+5),
`feat/passive-security-hardening-20261214` (+1),
`feat/a10-tcp-framing-audit` (+69).
O total é informativo, não aprova essas mudanças para produção.

Para gerar relatório no servidor:

```bash
cd /opt/orbymon
git fetch origin
bash scripts/audit-branches.sh
```

`audit-branches.sh` **não** altera nem remove branches; lê
`refs/remotes/origin`. Nunca usar `git reset --hard`, `push --force`
ou mesclar 56 divergências para "padronizar".

## Atualização padrão em cada servidor

Pré-requisitos: Ubuntu/Linux com instalação OrbyFlow em
`/opt/orbymon`, branch local `main`, checkout limpo,
`.venv` funcional, MariaDB `orbymon` e permissão root.

Para a **primeira** atualização, se o arquivo do atualizador
ainda não existe no checkout local, carregue somente o script
versionado pelo GitHub (não execute conteúdo de fonte aleatória):

```bash
cd /opt/orbymon
git fetch origin main
git show origin/main:scripts/update-fleet-safe.sh > /tmp/orbyflow-update-fleet.sh
bash -n /tmp/orbyflow-update-fleet.sh
bash /tmp/orbyflow-update-fleet.sh --check
```

Após revisar o status e o SHA apresentado:

```bash
sudo bash /tmp/orbyflow-update-fleet.sh --apply
```

Para servidor com **Grafana instalado e configurado**, use
o parâmetro opt-in `--dashboards` **e o endereço HTTPS verdadeiro
do painel administrativo**:

```bash
sudo bash /tmp/orbyflow-update-fleet.sh --apply --dashboards \
  --admin-url=https://SEU_HOST_ADMIN:8443
```

Nos próximos ciclos, com o script já presente na `main` local:

```bash
cd /opt/orbymon
bash scripts/update-fleet-safe.sh --check
sudo bash scripts/update-fleet-safe.sh --apply
```

**O que `--apply` faz**:

1. Valida branch `main`, árvore limpa, serviço MariaDB e `origin/main`.
2. Busca SHA remoto e garante que o avanço seja **fast-forward**.
3. Cria *worktree descartável* da nova versão e roda a suíte
   `unittest discover` e `bash -n` de todos os instaladores.
   Se falhar, **a produção ainda não foi alterada**.
4. Faz backup restrito root: commit anterior, `/etc/orbymon`,
   banco `orby_saved_filters` e Grafana quando solicitado.
5. Atualiza `main` com `git merge --ff-only` e aplica SQL
   idempotente para filtros, scans e notas de investigação.
6. Reinicia **somente** o painel administrativo, se já estava ativo.
   **Não instala/habilita** servidores, coletores ou timers.
7. Com `--dashboards`, chama **o mesmo provisionador completo**
   `scripts/deploy-live-dashboards.sh` da instalação nova. Atualiza
   os painéis oficiais compatíveis com as fontes, os dashboards
   dinâmicos de ASN/BGP/scans, os pré-requisitos SQL e a Central.
   Mantém o fornecedor CGNAT de `dashboard-catalog.env` ou do
   perfil de instalação. Quando `unknown`, painéis **exclusivos A10
   ficam ocultos** para evitar links enganosos. A rotina pode atualizar
   tabelas auxiliares e permissões MariaDB/ClickHouse; não ativa
   coletores/timers nem reconfigura equipamentos.

**Nunca copie `/etc/orbymon` ou senhas entre os provedores.**
Os mesmos executáveis podem funcionar com Huawei + A10,
Huawei + MikroTik ou outras combinações, mas a integração
precisa estar configurada e testada localmente.

## Servidor em branch diferente de main

O atualizador interrompe e informa a branch, **sem** trocar o checkout.
Antes de migrar, audite:

```bash
cd /opt/orbymon
git branch --show-current
git status --short
git fetch origin main
git log --oneline origin/main..HEAD
git diff --stat origin/main...HEAD
```

Se aparecer qualquer commit exclusivo, registre-o e avalie como PR
específico. Não execute `git checkout -f main` nem descarte
configurações personalizadas. O objetivo é convergir para `main`
**sem perder trabalho**.

## Validação pós-atualização

```bash
cd /opt/orbymon
git log -1 --oneline
systemctl is-active orbymon-admin.service
systemctl list-timers --all --no-pager | grep -E 'orbymon-(scan-watch|udp-watch|flow-rollup|a10)' || true
mariadb orbymon -e "
SELECT table_name FROM information_schema.tables
WHERE table_schema='orbymon'
AND table_name IN ('orby_scan_findings','orby_scan_windows',
                   'orby_udp_findings','orby_udp_windows',
                   'orby_saved_filters')
ORDER BY table_name;"
```

Na interface, valide `/analise/rapida`, `/analise` e
`/central-investigacao` no admin, e a **Central OrbyFlow** no Grafana.

Se o admin falhar:
`journalctl -u orbymon-admin.service -n 80 --no-pager`.
O diretório `/root/orbyflow-fleet-XXXXXXXX/` registra o commit
anterior e guarda backups. Não restaure automaticamente um dump
SQL sobre dados novos; faça análise e plano de retorno por servidor.

## Situação do CI

A suíte local do PR #65 foi aprovada (812 testes contabilizados,
39 ignorados), mas execuções do GitHub Actions apresentaram falhas
que ainda precisam ser inspecionadas. A aplicação multisservidor deve
ser sequencial, verificando primeiro um servidor e depois os demais,
não um rollout cego em paralelo.

## Novos dashboards em toda a frota (20/12/2026)

Nos servidores **já instalados e com Grafana**, depois de atualizar o
código na `main` execute:

```bash
cd /opt/orbymon
sudo bash scripts/update-fleet-safe.sh --apply --dashboards \
  --admin-url=https://HOST_REAL_DO_ADMIN:8443
```

A opção `--apply` sem `--dashboards` **não publica** a nova coleção
de painéis. O comando acima roda preflight/testes, faz backup e
publica o conjunto completo, preservando UID dos dashboards. Para
servidores sem Grafana, use apenas `--apply`. Quando o catálogo
estiver com fornecedor errado ou indefinido, corrija-o explicitamente:

```bash
sudo bash scripts/setup-dashboard-catalog.sh --cgnat a10 \
  --admin-url https://HOST_REAL_DO_ADMIN:8443
```

Substitua `a10` somente pelo fornecedor **real**:
`mikrotik`, `hillstone` ou `none`. Não classifique automaticamente
um fornecedor apenas porque ele exporta NetStream Huawei.
Este comando não instala coletores nem configura CGNAT.

### Instalações novas

`scripts/install.sh` agora executa `deploy-live-dashboards.sh`
**depois** que o wizard aplica a topologia, informando o fornecedor
CGNAT confirmado e a URL do painel. Exemplo para instalar amanhã,
21/12/2026, após clonar a `main` atual:

```bash
cd /opt
sudo git clone https://github.com/Br10Consultoria/FastNetMon.git orbymon
cd /opt/orbymon
sudo bash scripts/install.sh --public-host HOST_REAL --wizard
```

Para execução sem wizard (somente quando todos os parâmetros forem
conhecidos), acrescente `--huawei` ou `--mikrotik` para exportadores;
para fabricante NAT, use `--cgnat-vendor a10|mikrotik|hillstone|none`,
e `--a10-ip ENDERECO_REAL` **somente** para A10 com logs autorizados.
O fornecimento de apenas `--huawei` não confirma o NAT e deixa o
catálogo em `unknown`, sem painéis exclusivos A10.

Se `--sem-grafana` for selecionado, a publicação é corretamente pulada.
Reexecutar o instalador preserva o `CGNAT_VENDOR` já definido se
nenhuma nova escolha tiver sido fornecida.

### Validação em cada servidor

```bash
cd /opt/orbymon
git log -1 --oneline
find /var/lib/grafana/dashboards/orbymon -maxdepth 1 \
  -name 'orbyflow*.json' -printf '%f\n' | sort
cat /etc/orbymon/dashboard-catalog.env
systemctl is-active grafana-server orbymon-admin.service
```

Abra a **00 — Central OrbyFlow**, confira os links das consultas rápidas
e o painel **Portas, scans e investigação**, quando NetStream Huawei
e a estrutura de scans estiverem configurados. O Grafana provisiona
os arquivos; isso não garante que os coletores de cada módulo
tenham dados. Os painéis guardados fora do provider são preservados
pelo catálogo para eventual restauração.
