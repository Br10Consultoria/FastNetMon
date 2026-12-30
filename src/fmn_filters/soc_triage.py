"""Triagem informativa de ocorrencias ja registradas.

Nao modifica severidade, regra, evento, Telegram, NAT ou mitigacao.
Um evento observado pelo NetStream nao equivale a ataque comprovado.
"""
import math


def _number(value):
    if isinstance(value, bool):
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if math.isfinite(result) and result >= 0 else None


def assess(event):
    """Retorna rotulo, explicacao e ressalvas sem tomar decisao automatica."""
    if not event:
        return {"label": "Dados insuficientes", "reason": "Sem evento para classificar.", "notes": []}

    detection = str(event.get("detection") or "").lower()
    direction = str(event.get("direction") or "").lower()
    scope = str(event.get("scope") or "").lower()
    protocol = str(event.get("protocol") or "").lower()
    notes = []

    if scope in ("cgnat_pool", "cgnat_subscriber"):
        notes.append("IP publico de pool CGNAT e compartilhado. Atribuicao individual requer o IP privado associado e evidencias NAT correspondentes.")
        if scope == "cgnat_subscriber":
            notes.append("No escopo cgnat_subscriber o identificador privado pode estar no campo subscriber_ip; top_subscribers vazio nao significa falha de atribuicao.")
    elif event.get("entity_col") == "local_ip":
        notes.append("Um IP publico pode usar NAT compartilhado de parceiro; sem protocolo, porta publica, UTC e mapeamento vigente, nao atribuir assinante.")

    if detection == "c2":
        label = "Contato com indicador C2/proxy — investigar"
        reason = ("Correspondencia entre fluxo amostrado e lista de inteligencia. "
                  "Nao confirma malware, uso nao autorizado de proxy ou ataque; "
                  "familias/rotulos do feed nao substituem evidencias do host.")
    elif detection == "nat":
        label = "Anomalia operacional de portas NAT — investigar"
        reason = ("Alocacoes por minuto e portas ativas do A10 nao sao medidas de DDoS. "
                  "Correlacionar persistencia, historico do assinante e sinais de rede.")
    elif detection in ("flow", "filter"):
        pps = _number(event.get("pps"))
        mbps = _number(event.get("mbps"))
        remotes = _number(event.get("remote_ips"))
        syn_ratio = _number(event.get("syn_ratio"))
        size = (mbps * 1e6 / (pps * 8)) if pps and mbps is not None else None
        if (detection == "flow" and direction == "in" and protocol == "tcp"
                and mbps is not None and mbps >= 100
                and size is not None and size >= 1200 and size <= 1600
                and remotes is not None and remotes <= 20
                and syn_ratio is not None and syn_ratio <= 0.05):
            label = "TCP volumoso — verificar trafego legitimo"
            reason = ("Pacotes estimados grandes, poucas origens observadas e baixa proporcao SYN "
                      "inferida dos fluxos: compativel com transferencia de dados. "
                      "Nao descarta DDoS; verificar comportamento, portas e baseline.")
        else:
            label = "Anomalia de trafego — revisar evidencias"
            reason = ("Regra de fluxo/filtro acionada. Comparar com baseline, persistencia, "
                      "diversidade de origens e cobertura antes de confirmar ataque.")
        criteria = {"min_pps": "pacotes/s", "min_mbps": "Mbps", "min_remote_ips": "IPs remotos",
                    "min_syn_ratio": "proporção SYN", "min_zero_port_ratio": "proporção de porta zero"}
        matched = event.get("matched_limits")
        duration = _number(event.get("matched_minutes"))
        if detection == "flow" and isinstance(matched, list) and duration and duration.is_integer():
            names = [label for key, label in criteria.items() if key in matched]
            if len(names) >= 2:
                notes.append("Último evento F4 com " + " + ".join(names)
                             + f" simultâneos em cada minuto da janela de {int(duration)} min.")
                if (direction == "out" and protocol == "tcp" and duration >= 2
                        and {"min_remote_ips", "min_syn_ratio", "min_pps"}.issubset(matched)):
                    label = "SYN de saída persistente para múltiplos destinos"
                    reason = ("Taxa, diversidade de destinos e proporção SYN atingiram os limites juntos. "
                              "Investigue automações legítimas e possíveis varreduras antes de atribuir abuso.")
        if protocol == "tcp":
            notes.append("Flags TCP no NetStream podem representar flags agregadas do fluxo, nao pacotes individuais.")
        if event.get("remote_port") == 0 or event.get("local_port") == 0:
            notes.append("Porta zero no agregado pode representar portas nao retidas; nao afirmar que foi trafego real na porta 0.")
    else:
        label = "Sinal a revisar"
        reason = "Tipo de evento sem classificacao especifica; nenhuma confirmacao automatica."

    return {"label": label, "reason": reason, "notes": notes}


def confidence(event, correlation=None):
    """Gradua evidência disponível, sem inferir autoria ou infecção."""
    correlation = correlation or {}
    event = event or {}
    detection = event.get("detection")
    if detection == "nat":
        return "Capacidade operacional"
    if detection == "c2":
        return event.get("contact_level", "Contexto · IP listado")
    if detection not in ("flow", "filter"):
        return "Dados insuficientes"
    if correlation.get("corroborated") and not correlation.get("missing"):
        return "Sinais concordantes · revisar"
    limits = event.get("matched_limits")
    minutes = _number(event.get("matched_minutes"))
    if detection == "flow" and isinstance(limits, list) and minutes and minutes.is_integer() and minutes >= 2:
        known = ("min_pps","min_mbps","min_remote_ips","min_syn_ratio","min_zero_port_ratio")
        if sum(key in limits for key in known) >= 2:
            return "Critérios simultâneos persistentes"
    return "Sinal de regra · revisar"
