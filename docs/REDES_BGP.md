# Redes e clientes BGP — primeira etapa

Menu Monitoramento > Redes e clientes BGP. Cadastre uma linha por rede:
`Nome | ASN | prefixos IPv4 e IPv6 separados por espaço`.
A rede própria continua no perfil existente. Não cadastre agregados que
sobreponham redes próprias ou outros clientes. O ASN pode se repetir.
O cadastro é opcional e vazio em instalações antigas.

A consulta de banda é manual, somente leitura, na F2 MariaDB, em janela
de cinco minutos com três minutos de acomodação. Usa os ifIndexes de borda
e as faces NetStream 0 (entrada) e 1 (saída). Limite de consulta de 10s.
A ausência de amostras não comprova retirada de rota. Não há soma de
tráfego interno nem identificação de anúncios BGP neste recurso.

Esta etapa não altera o detector F4, CGNAT, mitigação, coleta, alertas
ou dashboards Grafana. A detecção por cliente e coleta de rotas BGP são
etapas posteriores. Valide a consulta com os contadores do equipamento.

## Dashboard Grafana (etapa 2)

Execute `bash scripts/deploy-live-dashboards.sh` após salvar redes,
clientes ou ifIndexes. O dashboard **Redes e clientes BGP** (UID
`orbyflow-redes-bgp`) é gerado com o cadastro local, sem segredos,
usando ClickHouse quando configurado, ou MariaDB. Não reinicia serviços.
Filtros de rede/cliente e família IPv4/IPv6; séries de banda por minuto
e tabelas de volume, pacotes e minutos observados. Usa a mesma seleção
de borda/direção da consulta administrativa, excluindo os três minutos
mais recentes. Não soma tráfego interno e não converte ausência em zero.
O cadastro atual classifica também os fluxos históricos.

O ASN no nome do cliente é informativo. A rede própria ainda não tem
mapeamento ASN por prefixo; a consolidação exata de um ASN compartilhado
entre rede própria e cliente fica para etapa posterior. Não há coleta de
rotas, alertas por cliente ou alteração de mitigação nesta etapa.
