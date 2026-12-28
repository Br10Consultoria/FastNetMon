# OrbyFlow — critérios para replicar servidores

**Decisão atual — manter em laboratório.** Homologar o leitor antes do coletor. Preservar o nfdump da distribuição, o link de produção, o diretório 1.7.11 e o diretório 1.8.1. Não reiniciar o coletor para testar o leitor.

## Verificação offline

No checkout de homologação, com Python 3.10+ e as dependências de desenvolvimento instaladas, execute em Bash, sem privilégios e sem variáveis de produção.

```bash
set -e
export ORBYMON_TEST_DB=0
for version in 1.7.11 1.8.1; do
  export ORBYMON_NFDUMP="/opt/nfdump-$version/bin/nfdump"
  bash scripts/check-nfdump-reader.sh
  bash scripts/test-incidents.sh
done
```

O teste usa o arquivo do repositório com 90 registros. No leitor 1.8.1 também grava uma cópia V3 temporária e lê o conjunto de 180 registros. Verifica cabeçalho, endereços, portas, protocolos, bytes e pacotes por registro, agregação por porta, SYN e janela CGNAT. A amostra local de leitura mista é IPv4 e não substitui a validação de exportadores reais. Guardar o SHA e a lista de testes ignorados de cada execução.

## O que bloqueia a liberação

| Área | Evidência necessária |
|---|---|
| Dados reais | Com as mesmas entradas históricas, comparar por chave e em inteiros os resultados dos dois leitores. Para V3 e leitura mista, usar o 1.8.1 e o resultado de referência do piloto. Conferir os 16.640 registros, 48.233.472 pacotes e bytes exatos do arquivo original. A medida arredondada de 49,42 GB não basta. No CSV contar o cabeçalho separadamente e conferir cada linha. |
| SOC e CGNAT | Comparar conjuntos de IPs, portas, direções, flags, interfaces, ASNs, UTC e contadores por grupo, inclusive IPv6, TCP SYN, scans, C2 e DDoS. Verificar sampling 1024 aplicado uma vez. Checar portas de origem e destino e limites de tempo. Só atribuir assinante com mapeamento NAT vigente e verificável. SOC em leitura, sem alterações de BGP ou mitigação. |
| Persistência e alertas | Usar MariaDB descartável com usuários separados para painel e pipeline. Rodar integrações de DB só nesse ambiente. Elas alteram dados e algumas usam o socket root. Testar reinício, reprocessamento, indisponibilidade e retomada do Telegram com transporte simulado. Exigir um alerta por transição. Validar ClickHouse real, filas, dashboards e atrasos sob carga. |
| Instalação e atualização | Instalar em VM limpa por SO suportado, repetir e atualizar uma cópia da versão anterior. Validar configurações, permissões, migrações, timers e consultas funcionais sob cada usuário do systemd. O preflight valida o leitor do processo que o executa. Conferir também admin.env, pipeline.env e drop-ins de cada unidade. O instalador mantém a correção 1.7.5 da distribuição e não promove 1.8.1 automaticamente. |
| Isolamento | Replicar o código por SHA revisado e gerar as credenciais de cada servidor separadamente. Não clonar senhas, chaves SSH/TLS, tokens, fatores de autenticação, dados de assinantes ou perfis de rede. Conferir ASN, prefixos, pools, ifIndex, fonte e retenção por provedor. Restringir painel e Grafana à rede administrativa com TLS válido e 2FA. Restringir coletores e syslog aos exportadores autorizados. Verificar que bancos não estão expostos. |
| Recuperação | Restaurar em máquina vazia e conferir contagens, consultas, configurações e histórico. O backup de atualização cobre tabelas selecionadas. O backup diário exclui arquivos nfcapd e logs NAT. Garantir recuperação independente de fluxos, NAT, ClickHouse, bancos e chaves em armazenamento protegido fora do servidor. Medir tempo de recuperação e perda máxima de dados. |

## Ordem de implantação

1. Aprovar CI, integrações e restauração. Registrar o SHA aprovado, versões, configurações anteriores e resultados de referência.
2. Testar o leitor candidato em paralelo, apenas sobre cópias fechadas, sem dupla ingestão ou envio. Confirmar o mesmo leitor em painel, importadores, alarmes, análises e caches. Recriar bases Geo/Tor compatíveis se usadas.
3. Após aprovação, integrar na main e atualizar um piloto. Confirmar o SHA antes de cada atualização. Interromper em caso de divergência, atrasos crescentes, falhas de serviço ou alertas duplicados.
4. Somente após homologação de todos os leitores, avaliar separadamente o coletor. **O 1.7.11 não lê V3.** Se já houver V3, manter o leitor compatível disponível mesmo ao reverter o coletor. Preservar os originais. Ensaiar reversão de código, configuração e esquema sem perder gravações posteriores ao backup.
5. Liberar por lotes só após o piloto passar pelo ciclo de coleta, detecção, notificação, retenção e recuperação. Registrar aceite por servidor.
