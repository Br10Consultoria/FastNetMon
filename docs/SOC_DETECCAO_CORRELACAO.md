# OrbyFlow SOC — homologação da correlação de detecções

## Objetivo e fontes

A tela existente Operação → Ocorrências de segurança → detalhe consulta, na janela UTC do evento F4, sinais dos detectores de varredura TCP/UDP, DDoS BGP e indicadores C2/botnet.

- F4 e alarmes por filtro continuam gerando eventos com limites e timers originais.
- Varreduras são correlacionadas por sentido e IP, sem confundir destino atacado com scanner remoto. Entrada usa apenas target_key dos achados verticais; horizontal recebido exige investigação específica dos destinos.
- C2 é contexto adicional, não confirmação de infecção ou ataque. Os registros são agregados e a saúde das fontes deve ser verificada.
- DDoS BGP pode reforçar o contexto de tráfego recebido, mas não é necessariamente sensor independente do NetStream.
- CGNAT permanece íntegro. Endereços públicos compartilhados, inclusive de parceiros, não identificam o assinante sem a porta pública, protocolo, hora UTC e configuração NAT vigente.

**Não há confirmação automática.** Detectores podem partilhar a mesma amostragem e não devem ser somados como votos independentes.

## O que mudou / não mudou

Mudou: navegação/rótulos, correlação read-only no detalhe, lacunas de fonte explícitas e links simplificados da Central Grafana. Dashboards complementares continuam publicados.

Não mudou: bidir.json, limiares do F4, fontes C2, filtros salvos, notificações Telegram, mitigação, NetStream, coletores A10/MikroTik/Hillstone, RADIUS, BGP, firewall ou configuração Huawei. Nenhuma implantação no servidor de produção.

## Testes de homologação em worktree isolado

Execute em servidor de testes, sem iniciar timers:

    cd /opt/orbymon
    git fetch origin feat/orbyflow-correlacao-soc-interface-20261221
    git worktree add --detach /tmp/orbyflow-soc-stage FETCH_HEAD
    cd /tmp/orbyflow-soc-stage
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest -v tests.test_attack_correlation
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest -v tests.test_dashboard_catalog
    PYTHONPATH=src /opt/orbymon/.venv/bin/python -m unittest discover -s tests -q
    cd /opt/orbymon
    git worktree remove /tmp/orbyflow-soc-stage

Se GitHub Actions não iniciar jobs, isso não valida nem invalida o código. Não mesclar até testar em homologação.

## Casos que exigem evidências reais

1. UDP/SYN flood recebido em um ou dois uplinks, sem contagem dupla da face.
2. Scan TCP e UDP originado, com IP de origem, alvo e janela.
3. IP público compartilhado de parceiro: não atribuir assinante por IP isolado.
4. Contato com IOC C2 sem outro comportamento: não confirmar infecção.
5. IP que recebe tráfego de origem listada: possível vítima, não atacante.
6. Falha de fonte C2 ou ausência de janelas TCP/UDP: cobertura incompleta, não estado saudável.
7. Tráfego legítimo QUIC/CDN, jogos e P2P: evitar falso positivo por volume, portas e ASN.
8. Incidente curto sem amostra de fluxo: informar limitação de NetStream.

Medir falsos positivos e negativos usando tráfego real, horários UTC, coleta por interface, limites operacionais e assinantes compartilhados, sem ativar mitigação automática.

## CGNAT — etapa posterior

Somente depois de calibrar os detectores iniciar adaptadores por fabricante (A10 Thunder, MikroTik e Hillstone). Não remover, desativar ou reconfigurar módulos/históricos CGNAT existentes nesta etapa.
