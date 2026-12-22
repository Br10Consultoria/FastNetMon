"""Correlação passiva e explicável para o detalhe de um incidente.

Sem criar eventos, mudar regras, interagir com roteadores ou notificar.
Fluxo F4, varreduras e listas C2 podem derivar do MESMO NetStream:
concordância de detectores não significa fontes independentes.
"""
from datetime import timedelta


def _run(cur, sql, args):
    """Consulta limitada por tempo, tamanho e intervalo explícito."""
    cur.execute("SET STATEMENT max_statement_time=2 FOR " + sql, args)
    return cur.fetchall()


def correlate(cur, key, attack):
    """Reúne evidência na direção correta, sem identificar assinante por IP público.

    key é o contexto validado pelo painel de ataques. Todo dado consultado é
    restrito à janela do incidente (com tolerância de 10 min para os detectores).
    Falhas de fonte são mostradas como cobertura incompleta, nunca como normalidade.
    """
    start = key["start"] - timedelta(minutes=10)
    end = key["end"] + timedelta(minutes=10)
    ip = key["entity"]
    direction = key["direction"]
    subscriber = key["entity_col"] == "subscriber_ip"
    shared_or_unverified = not subscriber
    signals, missing = [], []
    scanning = False
    botnet = False
    bgp = False
    seen = set()

    def query(name, sql, args):
        try:
            return _run(cur, sql, args)
        except Exception:
            missing.append(name)
            return ()

    for proto, table in (("TCP", "orby_scan_findings"), ("UDP", "orby_udp_findings")):
        if key["protocol"] and key["protocol"].lower() != proto.lower():
            continue
        coverage_table = "orby_scan_windows" if proto == "TCP" else "orby_udp_windows"
        coverage = query("Cobertura " + proto,
                         "SELECT COUNT(*) FROM " + coverage_table +
                         " WHERE bucket_end>=%s AND bucket_end<=%s",
                         (start, end))
        if not coverage or not coverage[0][0]:
            missing.append("Cobertura " + proto + ": sem janelas processadas")
        if direction == "out":
            # src_ip é IP observável de origem; IP público não identifica
            # assinante se houver NAT/compartilhamento de portas.
            match = "src_ip=%s"
        else:
            # Entrada: IP monitorado é ALVO, nunca origem do scan remoto.
            # Vertical target_key é o IP atingido; não assumir que horizontal
            # teve como alvo este IP sem evidência de destinos da janela.
            match = "kind='vertical' AND target_key=%s"
        sql = ("SELECT bucket_end,kind,target_key,destinations,ports,records FROM " + table +
               " WHERE bucket_end>=%s AND bucket_end<=%s AND direction=%s AND " +
               match + " ORDER BY bucket_end DESC LIMIT 21")
        rows = query("Varreduras " + proto, sql, (start, end, direction, ip))
        if len(rows) > 20:
            missing.append("Varreduras " + proto + ": resultado limitado")
        for r in rows[:20]:
            if r[1] not in ("horizontal", "vertical"):
                continue
            sig = ("scan", proto, r[1], r[0])
            if sig in seen:
                continue
            seen.add(sig)
            scanning = True
            signals.append({
                "family": "scan", "title": "Padrão de varredura " + proto,
                "detail": ("%s · alvo/porta %s · %s destinos · %s portas · janela %s UTC"
                           % (r[1], r[2], r[3], r[4], r[0]))
            })

    if direction == "out":
        # Somente contexto; ameaça listada não comprova infecção e agregação
        # por IP público não autoriza atribuição a um cliente.
        col = "cpe_ip" if subscriber else "public_ip"
        rows = query("Inteligência C2 (saída)",
                     "SELECT remote_ip,malware,first_seen,last_seen FROM orby_threat_hits "
                     "WHERE category='bot' AND " + col + "=%s AND last_seen>=%s "
                     "AND first_seen<=%s ORDER BY last_seen DESC LIMIT 11",
                     (ip, start, end))
        if len(rows) > 10:
            missing.append("Inteligência C2 (saída): resultado limitado")
        for remote, malware, first, last in rows[:10]:
            sig = ("c2", str(remote))
            if sig in seen:
                continue
            seen.add(sig)
            botnet = True
            signals.append({
                "family": "c2", "title": "Contato observado com indicador C2",
                "detail": "%s · %s · agregado %s a %s UTC; não comprova infecção" %
                          (remote, malware or "família não informada", first, last)
            })
    else:
        # Alvo de origem listada = possível vítima; nunca classificar alvo
        # como máquina infectada.
        rows = query("Inteligência C2 (entrada)",
                     "SELECT remote_ip,malware,first_seen,last_seen FROM orby_threat_inbound "
                     "WHERE category='bot' AND target_ip=%s AND last_seen>=%s "
                     "AND first_seen<=%s ORDER BY last_seen DESC LIMIT 11",
                     (ip, start, end))
        if len(rows) > 10:
            missing.append("Inteligência C2 (entrada): resultado limitado")
        for remote, malware, first, last in rows[:10]:
            sig = ("c2-in", str(remote))
            if sig in seen:
                continue
            seen.add(sig)
            botnet = True
            signals.append({
                "family": "c2", "title": "Origem externa listada atingiu este alvo",
                "detail": "%s · %s · agregado %s a %s UTC; alvo não é origem do ataque" %
                          (remote, malware or "família não informada", first, last)
            })
        rows = query("DDoS BGP (destino)",
                     "SELECT bucket_end,pps,mbps,remote_ips FROM orby_bgp_watch "
                     "WHERE dst_ip=%s AND bucket_end>=%s AND bucket_end<=%s "
                     "ORDER BY bucket_end DESC LIMIT 11", (ip, start, end))
        if len(rows) > 10:
            missing.append("DDoS BGP (destino): resultado limitado")
        if rows:
            bgp = True
            signals.append({
                "family": "bgp", "title": "Sinal volumétrico adicional sobre o destino",
                "detail": "%d janela(s) BGP observada(s); correlacionar interfaces e amostragem" %
                          min(len(rows), 10)
            })

    # Achados horários do detector comportamental: o mesmo NetStream pode
    # alimentar F4/scan/comportamento; nao tratar isto como evidencia independente.
    # A observacao comportamental registra IPs publicos nos fluxos de borda.
    # Um subscriber_ip privado nao pode ser inferido deste IP publico sem NAT.
    behavior = False
    if not subscriber:
        # Cada achado agrega a hora (bucket_end - 1h, bucket_end]. Selecionar
        # apenas horas que se sobrepoem a janela UTC do incidente, nao todo o dia.
        hour_after = end + timedelta(hours=1)
        coverage = query("Cobertura comportamental",
                         "SELECT COUNT(*) FROM orby_behavior_windows "
                         "WHERE bucket_end>%s AND bucket_end<%s",
                         (start, hour_after))
        if not coverage or not coverage[0][0]:
            missing.append("Cobertura comportamental: sem janelas horarias processadas")
        sql = ("SELECT bucket_end,protocol,kind,port,peers,slices,records "
               "FROM orby_behavior_findings WHERE bucket_end>%s AND bucket_end<%s "
               "AND direction=%s AND ip=%s")
        args = (start, hour_after, direction, ip)
        if key["protocol"] in ("tcp", "udp"):
            sql += " AND protocol=%s"
            args += (key["protocol"],)
        sql += " ORDER BY bucket_end DESC,records DESC LIMIT 11"
        rows = query("Achados comportamentais", sql, args)
        if len(rows) > 10:
            missing.append("Achados comportamentais: resultado limitado")
        for at, proto, kind, port, peers, slices, records in rows[:10]:
            sig = ("behavior", at, str(proto), str(kind), int(port))
            if sig in seen:
                continue
            seen.add(sig)
            behavior = True
            signals.append({
                "family": "behavior", "title": "Padrao comportamental horario (%s)" %
                ("persistente" if kind == "persistent" else "distribuido" if kind == "distributed" else str(kind)),
                "detail": ("%s/%s · %s pares remotos · %s fatias de 10min · %s registros amostrados · "
                           "hora ate %s UTC; mesma origem NetStream, nao confirma ataque" %
                           (proto, port, peers, slices, records, at))
            })

    # Estado das fontes de IOC: um feed desatualizado nao equivale a
    # ausencia de contatos maliciosos.
    feed_rows = query("Saude das fontes C2",
                      "SELECT label,status,last_ok FROM orby_threat_sources "
                      "ORDER BY label LIMIT 51", ())
    if not feed_rows:
        missing.append("Inteligencia C2: sem fontes verificaveis")
    else:
        if len(feed_rows) > 50:
            missing.append("Inteligencia C2: fontes limitadas")
        for label, status, last_ok in feed_rows[:50]:
            if str(status).lower() != "ok" or not last_ok:
                missing.append("Feed C2 indisponivel: " + str(label)[:80])

    detection = (attack or {}).get("detection", "")
    severity = (attack or {}).get("severity", "")
    flow_signal = detection in ("flow", "filter")
    # Mesmo IP público de saída pode conter dezenas de assinantes distintos.
    # Não cruzar dois padrões públicos como se fossem o mesmo originador.
    scan_attributable = scanning and (direction == "in" or subscriber)
    if flow_signal and scan_attributable:
        assessment = "Sinais concordantes F4/filtro + varredura — priorizar revisão"
    elif flow_signal and bgp:
        assessment = "Sinais concordantes F4/filtro + DDoS BGP — priorizar revisão"
    elif flow_signal and severity in ("critical", "high"):
        assessment = "Regra de tráfego de severidade alta — revisar evidências"
    elif scanning or bgp or behavior:
        assessment = "Padrão adicional observado — revisar evidências"
    else:
        assessment = "Sem corroboração adicional comprovada"
    if scanning and direction == "out" and shared_or_unverified:
        assessment += " (origem pública compartilhável, sem atribuição de assinante)"
    if missing:
        assessment += " (fontes incompletas)"

    limitations = [
        "Não é confirmação automática de ataque. F4, filtros e varreduras podem derivar da mesma amostragem.",
        "IOC C2 e reputação são contexto; nunca confirmam ataque ou infecção isoladamente.",
    ]
    if shared_or_unverified:
        limitations.append(
            "IP público pode ser compartilhado por CGNAT de parceiro: sem porta pública, "
            "protocolo, horário e mapeamento NAT não é possível atribuir um assinante."
        )
    if botnet:
        limitations.append("Correspondências C2 usam primeiro/último registro agregado; não provam coincidência exata do minuto.")
    if subscriber:
        limitations.append("Achados comportamentais por IP publico nao foram atribuidos a este assinante privado sem correspondencia NAT verificavel.")
    if behavior:
        limitations.append("Comportamento horario e F4/varreduras podem usar o mesmo NetStream; observacoes nao confirmam ataque nem sucesso de login.")
    return dict(assessment=assessment, signals=signals[:30],
                missing=sorted(set(missing)), limitations=limitations,
                direction=direction, corroborated=bool(flow_signal and (scan_attributable or bgp)),
                # Não alterar o estado do incidente nem o Telegram nesta etapa.
                verdict="investigacao_humana")
