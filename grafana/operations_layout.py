"""Apresentação do catálogo provisionado. Não altera consultas nem variáveis."""
from copy import deepcopy

PORTS = "orbyflow-portas-scans"
HOME = "orbyflow-central"
TAG = "operacao-v1"
SECTIONS = [
    ("Visão executiva", "Compare os volumes da rede e os sinais de segurança no período."),
    ("Tráfego e interfaces", "Investigue portas, IPs de origem e destino e taxas por protocolo."),
    ("Central SOC", "Cruze evidências por IP e confira as regras antes de classificar um incidente."),
    ("Ocorrências recebidas e originadas", "Use o sentido para separar tráfego contra a rede e tráfego dos clientes."),
    ("C2 e reputação", "Um contato com IP listado é um indício. Confira porta, recorrência e contexto."),
    ("CGNAT e capacidade", "Consumo de portas indica uso de recursos. Atribuição exige dados de tradução."),
    ("Redes, trânsito BGP e ASN", "Compare redes monitoradas e concentração por sistema autônomo."),
    ("Saúde e cobertura", "Confira as janelas processadas antes de interpretar períodos sem sinais."),
]
GROUP = {"Tráfego e capacidade": 1, "Segurança e investigação": 2,
         "CGNAT": 5, "Redes e trânsito BGP": 6}


def central(home, uids, admin):
    if TAG in home.get("tags", []):
        return
    links = [[] for _ in SECTIONS]
    if "orbyflow-ddos-overview" in uids:
        links[0].append("- [Resumo da rede](/d/orbyflow-ddos-overview)")
    for panel in home["panels"]:
        if panel["type"] != "text" or panel["title"] not in GROUP or panel.get("targets"):
            raise ValueError("Central personalizada. Confira o catálogo antes de atualizar.")
        for line in panel["options"]["content"].splitlines():
            if admin and line.startswith("**Consultas rápidas / Análise avançada:**"):
                links[2].extend([f"- [Consultas rápidas]({admin}/analise/rapida)",
                                 f"- [Análise avançada]({admin}/analise)"])
                continue
            slot = GROUP[panel["title"]]
            if "](/d/orbyflow-f4-ataques)" in line:
                slot = 3
            elif any("](/d/orbyflow-"+key+")" in line for key in ("c2-botnets", "reputacao")):
                slot = 4
            elif "](/d/orbyflow-grupos-asn)" in line:
                slot = 6
            if line.strip():
                links[slot].append(line)
    if PORTS in uids:
        links[7].append("- [Estado dos detectores TCP e UDP](/d/orbyflow-portas-scans?viewPanel=11)")
    if admin:
        for slot, label, route in ((2, "Evidências por IP", "evidencias-ip"),
                                   (2, "Simulador SOC", "simulador-soc"),
                                   (3, "Ocorrências no Admin", "ataques"),
                                   (7, "Saúde do OrbyFlow", "saude")):
            links[slot].append(f"- [{label}]({admin}/{route})")
    cards = []
    for i, (title, intro) in enumerate(SECTIONS):
        if links[i]:
            content = intro + "\n\n" + "\n".join(links[i])
            cards.append(dict(id=i+1, type="text", title=f"{i+1:02}   {title}",
                              options=dict(mode="markdown", content=content)))
    y = 0
    for start in range(0, len(cards), 2):
        pair = cards[start:start+2]
        height = max(5, max(c["options"]["content"].count("\n") for c in pair)+2)
        for x, card in enumerate(pair):
            card["gridPos"] = dict(x=x*12, y=y, w=24//len(pair), h=height)
        y += height
    home["panels"] = cards
    home.setdefault("tags", []).append(TAG)


def override(panel, matcher, name, **props):
    panel["fieldConfig"]["overrides"].append({
        "matcher": {"id": matcher, "options": name},
        "properties": [{"id": key, "value": val} for key, val in props.items()]})


def ports(board):
    if TAG in board.get("tags", []):
        return
    panels = board["panels"]
    expected = "ssttttststttt"
    if len(panels) != 13 or any(p["id"] != i+1 or p["type"] != ("table" if t == "t" else "timeseries")
                                for i, (p, t) in enumerate(zip(panels, expected))):
        raise ValueError("Estrutura de Portas e scans desconhecida.")
    for i, p in enumerate(panels[:2]):
        p["gridPos"] = dict(x=i*12, y=0, w=12, h=9)
        for proto, color in (("TCP", "#5794F2"), ("UDP", "#FFB357")):
            override(p, "byRegexp", f"^(value[ _])?({proto.lower()}|{proto})$",
                     displayName=proto, color=dict(mode="fixed", fixedColor=color))
    y = 9
    for p, height in zip(panels[2:], (10, 10, 10, 9, 7, 9, 7, 9, 5, 7, 7)):
        p["gridPos"] = dict(x=0, y=y, w=24, h=height)
        y += height
    for p in panels[3:5]:
        override(p, "byName", "IP", **{"custom.width": 350, "custom.wrapText": True})
        override(p, "byName", "Pais", displayName="País")
    for field, label in (("Nome_entrada", "Interface de entrada"), ("Saida", "Saída"),
                         ("Nome_saida", "Interface de saída")):
        override(panels[5], "byName", field, displayName=label)
    for p in panels[11:]:
        override(p, "byName", "Pares_Observados", displayName="Pares observados")
        override(p, "byName", "Processado_UTC", displayName="Processado em UTC")
    notes = [
        ("Tráfego observado", "Tipo e família de IP filtram os seis gráficos e tabelas de tráfego. O uso de uma porta isoladamente não confirma ataque."),
        ("Achados de segurança", "Os detectores têm critérios próprios. Os filtros de tipo e família de IP acima se aplicam somente ao tráfego."),
        ("Cobertura global", "Somente o período se aplica aqui. O detector UDP acompanha portas selecionadas. Compare cada detector com seu próprio histórico."),
    ]
    for i, (before, (title, content)) in enumerate(zip((1, 7, 11), notes)):
        y = panels[before-1]["gridPos"]["y"]
        for p in panels[before-1:len(expected)]:
            p["gridPos"]["y"] += 4
        panels.append(dict(id=14+i, type="text", title=title,
                           gridPos=dict(x=0, y=y, w=24, h=4),
                           options=dict(mode="markdown", content=content)))
    panels.sort(key=lambda p: (p["gridPos"]["y"], p["gridPos"]["x"]))
    board.setdefault("tags", []).append(TAG)


def layout(board, uids, admin=""):
    result = deepcopy(board)
    if board["uid"] == HOME:
        central(result, uids, admin)
    elif board["uid"] == PORTS:
        ports(result)
    return result
