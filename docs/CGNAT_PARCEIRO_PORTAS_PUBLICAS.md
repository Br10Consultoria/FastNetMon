# Relatório de IP público e porta no painel Análise Avançada

O objetivo é investigar **qualquer IPv4 público observado pelo Huawei**
(inclusive IP de parceiros, sem depender da classificação `dedicated` ou
de pools CGNAT cadastrados), sem abrir outra página/dashboard.

## Onde encontrar

Admin atual: **Investigação → Análise Avançada** (`/analise`).
O bloco **Relatório de IP público e portas — Huawei** aparece no começo da
página para operadores já autorizados a consultas NAT (2FA/allowlist).
Nenhuma rota ou item de menu novo.

Campos: IP público, sentido (entrada/saída), protocolo (TCP/UDP),
início e fim UTC e porta pública opcional. **A saída usa a porta de
ORIGEM**, e **a entrada usa a porta de DESTINO**. O sentido e o protocolo
aparecem no cabeçalho e no nome do arquivo CSV; o relatório mostra somente:

| IP público | Porta pública | Data/hora UTC | Tráfego |
|---|---|---|---|
| 45.238.171.3 | porta observada | primeiro até último UTC | bytes e pacotes estimados |

O número ilustrativo do IP não implica que ele seja um IP exclusivo
de cliente. Neste caso, o `45.238.171.3` faz parte de um bloco /29
de parceiro que opera CGNAT em MikroTik com distribuição estática de
portas. O sistema **não atribui IP privado**: encaminhe o relatório
com protocolo/sentido/horário UTC para o parceiro correlacionar com a
tabela de portas **vigente naquele horário**.

O botão **Exportar CSV** gera quatro colunas como a tabela, com
nome `orbyflow-portas-<tcp|udp>-<out|in>.csv`. O relatório não busca
identidades no A10, não altera mapeamentos NAT e não cria alerta.

## Limitações importantes

- NetStream Huawei pode estar amostrado; somente arquivos nfcapd
  encerrados são consultados. Sem dados não significa sem tráfego.
- Busca por IP público **exato** e até 60 minutos; preferir 5–15 min.
- Resultados limitados aos **200 maiores registros por bytes**, não
  aos primeiros 200 da captura; isso **não é relatório exaustivo**.
- Data/hora vem de início/fim observados de fluxo no exportador em UTC.
  A precisão depende de sincronismo e cobertura do fluxo.
- Em tráfego recebido, a porta de destino **não comprova** que houve
  NAT para um assinante; cabe ao parceiro validar estado e regras.
- Uma consulta do IP por si só não identifica o IP privado, o cliente
  nem comprova ataque; o parceiro precisa do mapeamento de portas.
- Não altera configurações Huawei, A10, MikroTik, coleta ou Telegram.

## Homologação isolada (sem deploy)

```bash
cd /opt/orbymon
git fetch origin feat/partner-cgnat-public-port-evidence-20261221
git worktree add --detach /tmp/orbyflow-partner-cgnat \
  origin/feat/partner-cgnat-public-port-evidence-20261221
cd /tmp/orbyflow-partner-cgnat
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests \
  -p test_partner_cgnat_evidence.py -v
PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q
```

Depois dos testes e aprovação: PR pode ser integrada à main e
implantada via update-fleet-safe.sh; **não instalar servidor novo** agora.

## Atalhos e relatório detalhado

Nos achados TCP/UDP de saída e contatos C2/reputação, o atalho prepara o formulário existente com IP público, protocolo, destino/porta remota quando observados e janela UTC. Para contatos agregados, usa os últimos até 60 minutos incluindo o minuto final. O operador confirma os filtros e executa o relatório. A exportação compacta de quatro colunas continua disponível; a detalhada inclui protocolo, IP/porta remotos, flags, horários, contadores estimados e interfaces. Nenhum atalho atribui assinante, envia relatório ou altera coleta. Porta remota zero não é substituída pela porta do indicador.
