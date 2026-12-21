# Auditoria de navegação e alertas de ocupação NAT — 21/12/2026

## Diagnóstico da navegação

O arquivo `admin/templates/base.html` define **um único item por endpoint**
nos dropdowns principais; portanto **não encontramos submenus que apontem para
a mesma rota**. O problema de UX é funcionalidade com escopo parecido espalhada
em vários locais:

| Grupo | Itens | Diferença real |
|---|---|---|
| Investigação | Investigar, Central de investigação, Análise consolidada de IP | Início de investigação, correlação por período e evidências por IP |
| Investigação | Tráfego por portas, Análise avançada, CGNAT — investigar portas por IP | Fluxo NetStream, consulta nfdump genérica, diversidade de portas NETMAP |
| Investigação | CGNAT — tráfego de saída, CGNAT — comportamento 24h, Segurança CGNAT MikroTik | Série de tráfego Huawei, baseline CGNAT, ocorrências do importador MikroTik |
| Investigação | CGNAT MikroTik, CGNAT — investigar portas por IP, relatório Huawei em Análise avançada | Traduções não amostradas quando disponíveis, portas distintas amostradas, portas públicas observadas |
| Detecção e Monitoramento | Alarmes, Regras, Ataques, Telegram | Configuração, evidências, eventos e avisos; títulos têm sido interpretados como conclusões de ataque |

Não remover uma rota sem validar seus usuários, fontes de dados, exports e testes.
Reorganizar futuramente a navegação por **tarefa** (consultar IP/porta,
investigar evento, configurar detecção, notificações) com atalhos internos,
sem criar dashboard adicional nem perder funções.

## Alertas: o que é possível afirmar

### A10 Thunder: já há contadores de log, mas os limiares são do OrbyFlow

- `orby_nat_user_minute`: alocações/minuto e **estimativa** de portas ativas
  por IP privado, construídas a partir de syslog de criação/liberação.
- `/etc/orbymon/bidir.json` → `nat_rules`: define **limiares de detecção
  OrbyFlow**, não necessariamente a cota efetiva configurada no A10.
- `/etc/orbymon/telegram.env`: `ORBYMON_NOTIFY_MIN_SEVERITY=high` pode
  impedir o envio de eventos NAT `warning`.
- Nova opção `ORBYMON_NOTIFY_NAT_PORTS=1` (na tela Telegram) permite
  notificar eventos `detection=nat` do A10 que tenham
  `details.evidence_type=a10_nat_operational` e
  `details.active_ports >= details.thresholds.min_active_ports`, mesmo
  se o aviso for `warning`. Não reduz a severidade geral.
- O aviso informa **a cota da regra no OrbyFlow**, não inventa a cota real
  do A10. Requer conferência manual das políticas (por pool, contrato ou
  assinante) do equipamento. Se a quota real for 4.000, uma regra OrbyFlow
  com 20.000 **não** avisará em 4.000. Ajustar somente depois da conferência.
- Sem lembretes periódicos nem mensagem de "ataque encerrado" para
  o episódio NAT: será enviado um aviso inicial por regra/IP. Novo aviso
  somente após encerramento por inatividade e novo episódio.
- Nenhuma ação de mitigação/bloqueio é vinculada ao aviso.

### MikroTik RouterOS: a integração existente não mede portas ocupadas

A importação piloto `mikrotik_nat_observed` é histórica por tradução,
sem contagem validada de **portas simultâneas alocadas** por assinante.
O RouterOS disponibiliza `/ip firewall connection print count-only`
e atributos NAT da conexão, mas **número de sessões não equivale** a
quantidade de portas alocadas nem a saturação de um bloco estático.
É necessário um coletor read-only por equipamento, escopo de IP/porta
e contador de traduções simultâneas/erros de esgotamento validado.
Não disparar alerta a partir de NetStream amostrado.

### Hillstone StoneOS: utilizar alarmes NAT444 do próprio equipamento

Em modelos/firmwares compatíveis, a documentação Hillstone registra
alarme nativo de **utilização de portas NAT444 por usuário**
(ID `0x4608021d`), além de comandos de consulta read-only como
`show snat ... ports-map src <IP> detail`. Integrar syslog recebido
com parser estrito, origem autorizada, modelo/versão, IP e limiar,
sem repetir mensagens que indiquem o mesmo episódio.
Não confundir esse evento com sessões IP não NAT.

## Próximos gates, antes de ativar em produção

1. Levantar as quotas **reais** no A10 e ajustar `min_active_ports`
   **sem alterar o dispositivo**. Se o equipamento bloquear a quota,
   um evento "port unavailable" poderá ser sinal mais preciso de
   esgotamento efetivo.
2. Confirmar se o A10 está recebendo logs íntegros e se o estado NAT
   estimado não foi afetado por reinicialização ou perdas de syslog.
3. Homologar novas mensagens do Telegram em simulação, com deduplicação,
   sem envio real durante testes.
4. Habilitar somente a opção A10 em Notificações → Telegram após
   confirmação. A funcionalidade é opt-in e fica desligada no deploy.
5. Para MikroTik/Hillstone, conectar coletor autorizado read-only
   e validar os contadores reais, antes de habilitar qualquer aviso.
