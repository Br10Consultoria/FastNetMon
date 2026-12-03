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
