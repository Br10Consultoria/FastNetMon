"""Prioridade operacional informativa para o detalhe de uma ocorrência SOC.

Pure function: nao escreve eventos, nao altera severidade, Telegram ou NAT.
Os sinais compartilham a fonte NetStream e NAO confirmam ataques.
"""


def _int(value):
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number >= 0 else None


def _strong_inbound_history(key, correlation):
    """Exige alvo/servico explicitos e persistencia em janela 6h completa."""
    if key.get("direction") != "in":
        return None
    proto = str(key.get("protocol") or "").lower()
    port = _int(key.get("local_port"))
    if proto not in ("tcp", "udp") or not port:
        return None
    for window in correlation.get("long_history") or ():
        if (window.get("hours") != 6 or window.get("state") != "complete"
                or _int(window.get("available")) != 6):
            continue
        for finding in window.get("findings") or ():
            if (str(finding.get("protocol") or "").lower() != proto
                    or _int(finding.get("port")) != port
                    or finding.get("kind") != "distributed"
                    or finding.get("low_volume") is not False):
                continue
            peers = _int(finding.get("peers"))
            slices = _int(finding.get("slices"))
            active = _int(finding.get("active_hours"))
            qualified = _int(finding.get("qualified_hours"))
            if (peers is not None and peers >= 24
                    and slices is not None and slices >= 12
                    and active is not None and 4 <= active <= 6
                    and qualified is not None and 4 <= qualified <= 6):
                return finding
    return None


def assess_priority(key, attack, correlation, triage=None):
    """Classifica PARA REVISAO HUMANA: priority/suspect/context.

    Prioridade alta so vale para entrada em alvo+porta conhecidos com
    persistencia distribuida forte 6h; nunca identifica originador CGNAT.
    """
    key = key or {}
    correlation = correlation or {}
    triage = triage or {}
    notes = ["Classificacao apenas visual; nao confirma ataque, login ou comprometimento."]
    direction = key.get("direction")
    public_shared = direction == "out" and key.get("entity_col") != "subscriber_ip"
    if public_shared:
        notes.append(
            "Saida por IP publico pode agregar diversos clientes. Atribuicao requer "
            "porta publica de origem, protocolo, hora UTC e mapeamento NAT A10/MikroTik."
        )
    if correlation.get("missing"):
        notes.append("Ha fontes ou janelas incompletas; nenhum dado ausente prova normalidade.")
    if not isinstance(attack, dict) or not attack:
        return dict(level="context", label="Informacao contextual",
                    reason="Sem ocorrencia valida para graduar a investigacao.",
                    notes=notes)
    detection = str(attack.get("detection") or "").lower()
    if detection in ("c2", "nat"):
        reason = (
            "Indicador C2/reputacao isolado nao prova infeccao nem ataque."
            if detection == "c2" else
            "Consumo ou alocacao de portas NAT e um dado operacional, nao prova ataque."
        )
        return dict(level="context", label="Informacao contextual",
                    reason=reason, notes=notes)
    # Nao confundir agregado TCP grande e baixo SYN com DDoS confirmado.
    if "TCP volumoso" in str(triage.get("label") or ""):
        return dict(level="context", label="Informacao contextual",
                    reason="Trafego TCP volumoso com sinais de transferencia legitima; "
                           "validar baseline e detalhes antes de priorizar.",
                    notes=notes)
    strong = _strong_inbound_history(key, correlation)
    if strong is not None and detection in ("flow", "filter"):
        return dict(
            level="priority", label="Investigacao prioritaria",
            reason=("Entrada %s/%s com %s origens, %s fatias e %s/6 horas "
                    "qualificadas em historico completo. Verificar servico exposto, "
                    "firewall e logs do destino." %
                    (key["protocol"].upper(), key["local_port"],
                     strong["peers"], strong["slices"], strong["qualified_hours"])),
            notes=notes + [
                "F4, scan e comportamento podem usar o mesmo NetStream: "
                "concordancia nao significa confirmacao por fontes independentes."
            ],
        )
    history = any(
        w.get("state") == "complete" and bool(w.get("findings"))
        for w in correlation.get("long_history") or ()
    )
    signals = any(
        s.get("family") in ("behavior", "scan", "bgp")
        for s in correlation.get("signals") or ()
    )
    if history or signals or detection in ("flow", "filter"):
        if public_shared:
            reason = ("Padrao de rede a investigar, mas IP publico compartilhado "
                      "nao identifica o cliente responsavel.")
        elif history:
            reason = ("Padrao persistente observado; cobertura e filtros de porta "
                      "devem ser conferidos antes de concluir incidente.")
        elif signals:
            reason = "Ha sinais adicionais de trafego/varredura a revisar."
        else:
            reason = "Regra de fluxo acionada, ainda sem persistencia suficiente para priorizacao."
        return dict(level="suspect", label="Comportamento suspeito",
                    reason=reason, notes=notes)
    return dict(
        level="context", label="Informacao contextual",
        reason="Os dados disponiveis nao sustentam prioridade alta de investigacao.",
        notes=notes,
    )
