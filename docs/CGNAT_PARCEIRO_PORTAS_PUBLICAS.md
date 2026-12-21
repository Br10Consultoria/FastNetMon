# CGNAT estático de parceiro — consulta de portas públicas (Huawei pós-NAT)

O IP público `45.238.171.3` foi descrito como parte de um bloco **/29
compartilhado por um parceiro**, com CGNAT em **MikroTik e blocos estáticos
de portas**. Apesar de atualmente aparecer em F4 como `dedicated`, ele
**não representa necessariamente um cliente nem um IP dedicado a um
único assinante**.

## Consulta no Admin

Menu: **Investigação → Parceiro CGNAT — portas públicas**.
URL: `/parceiro-cgnat-portas`, somente usuários autorizados a NAT via 2FA.

1. IP público exato, como `45.238.171.3`.
2. Sentido **saída**: buscar IP público como origem e **porta de origem**
   como porta pública pós-NAT. Sentido **entrada**: buscar IP público como
   destino e **porta de destino**; entrada pode não comprovar tradução ativa.
3. Protocolo TCP **ou** UDP (tabelas ou exceções de portas podem diferir).
4. Início/fim **UTC**, preferencialmente 5–15 minutos do evento,
   máximo 60 minutos, não superior à retenção de 15 dias.
5. **Ranking das portas públicas**: principais portas, registros,
   pacotes/bytes estimados, PPS e Mbps médios da janela escolhida.
6. **Fluxos individuais**: IP remoto, porta remota, porta pública exata,
   protocolo, início/fim UTC, flags agregadas, ifIndexes e volume.
   Após escolher uma porta no ranking, clique **Ver fluxos desta porta**.
7. **Exportar evidências CSV** e encaminhar ao parceiro.

Também há atalho de preparação a partir dos detalhes de eventos F4
públicos; o link **não consulta automaticamente**. Selecione horário UTC.

### Exemplo para encaminhar ao parceiro

- IP público: `45.238.171.3`
- Sentido: saída
- Protocolo: TCP
- Porta pública (origem pós-NAT): **a porta efetivamente observada**
- Destino IP:porta: **conforme fluxo capturado**
- Primeiro/último UTC: **conforme fluxo capturado**

O parceiro consulta a distribuição estática **vigente naquela data/hora**
no MikroTik, incluindo regras excepcionais e reversões, e retorna o
**IP privado**. Para associar um cliente, o parceiro deve confirmar
sessão DHCP/PPPoE e identidade administrativa, quando aplicável.

**Nunca deduzir IP privado a partir do endereço público /29.**

## Limitações

- Coleta Huawei NetStream pós-NAT é amostrada; nem toda tradução aparece
  e nem toda porta ativa aparecerá. Um resultado vazio **não exclui**
  uso ou evento de ataque.
- Ranking mostra top 200 portas (por bytes); fluxos individuais são top
  200 por bytes. Não são necessariamente toda a população observada.
  Para evidência de port específico, filtre a porta e diminua o período.
- O horário do fluxo `first/last` é UTC do exportador; a precisão depende
  da sincronização NTP e das janelas/exportação.
- Contadores de pacotes e bytes são estimados conforme escala de sampling
  do NetStream; fluxo não é conexão, flag agregada não é SYN/ACK PPS.
- Consulta `nfdump` é apenas leitura; usa o comando `-t` para restringir
  o intervalo real, além de selecionar arquivos fechados pela janela.
- Exportação CSV não contém IP privado ou identidade do assinante.
- O A10 local não participa desta consulta, nem a base NAT MikroTik piloto
  do OrbyFlow: são fontes diferentes.
- Não altera classificação `dedicated` automaticamente, nem regras de NAT,
  BNG, alertas Telegram ou mitigação.

## Testes antes de integrar à main

```bash
cd /opt/orbymon
git fetch origin feat/partner-cgnat-public-port-evidence-20261221
git worktree add --detach /tmp/orbyflow-partner-cgnat \
  origin/feat/partner-cgnat-public-port-evidence-20261221
cd /tmp/orbyflow-partner-cgnat
PYTHONPATH=src /opt/orbymon/.venv/bin/python \
  -m unittest discover -s tests -p 'test_partner_cgnat_evidence.py' -v
PYTHONPATH=src /opt/orbymon/.venv/bin/python \
  -m unittest discover -s tests -q
```

Testes executam em worktree isolado, sem atualizar serviço. Depois de
aprovados, atualizar Admin via `update-fleet-safe.sh --apply`; não
precisa `--dashboards`. Nenhuma instalação nova até finalização.
