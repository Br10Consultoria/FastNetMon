"""Organização visual dos painéis existentes. Mantém os IDs e os dados locais."""
from copy import deepcopy

TAG = "noc-soc-v1"
NOC = "orbyflow-ddos-overview"
F4 = "orbyflow-f4-ataques"
C2 = "orbyflow-c2-botnets"
ANALYSIS = "orbyflow-analise-ataques"
OUT = "orbyflow-ataques-originados"
FILES = {"orbyflow-overview.json": NOC, **{uid+".json": uid for uid in (F4, C2, ANALYSIS, OUT)}}
# Altura e IDs, da esquerda para a direita. A grade do Grafana tem 24 colunas.
ROWS = {
    NOC: [(4, 4, 3, 1, 2), (9, 5, 22), (8, 6, 11), (9, 12), (10, 8),
          (9, 9, 10), (12, 21, 7)],
    F4: [(4, 2, 3, 4, 5), (5, 1), (9, 6, 8), (10, 9), (9, 7),
         (10, 10), (10, 11), (9, 12), (10, 13), (9, 14)],
    C2: [(5, 1, 2, 3, 4), (9, 5), (9, 6), (9, 7, 8), (5, 12, 13, 9, 10), (10, 11)],
    ANALYSIS: [(4, 1, 2, 3, 4), (8, 6), (10, 11), (9, 7, 8), (9, 9, 10), (10, 12)],
    OUT: [(4, 4, 5), (9, 8, 9), (10, 7), (10, 10)],
}
TITLES = {
    NOC: ("NOC — Tráfego e alertas", {
        1: "Alertas no período", 2: "ASNs atribuídos aos alertas", 3: "Países de origem",
        4: "Volume estimado • Huawei", 5: "Tráfego por protocolo • bit/s",
        22: "Pacotes por protocolo • pps", 6: "Alertas por minuto",
        7: "Geolocalização dos alertas", 21: "Geolocalização do tráfego • Huawei"}),
    F4: ("SOC — Ocorrências por IP e sentido", {
        2: "Detecções recebidas", 3: "Detecções originadas", 9: "Sinais registrados no período"}),
    C2: ("SOC — Contatos com indicadores de C2 e reputação", {
        1: "Origens com contato • C2", 2: "Destinos listados • C2",
        3: "Origens com contato • reputação", 4: "Fontes com falha agora",
        7: "Famílias indicadas pelas fontes", 8: "Estado das fontes"}),
    ANALYSIS: ("SOC — Vetores e evidências", {
        1: "Detecções recebidas", 2: "Detecções originadas", 3: "IPs locais em eventos de entrada",
        4: "Pico recebido", 8: "Redes de origem em eventos recebidos", 9: "IPs locais por eventos recebidos"}),
    OUT: ("SOC — Investigação de saída", {
        4: "Eventos de saída", 5: "IPs distintos nos eventos de saída",
        8: "Eventos por hora", 9: "Distribuição por regra"}),
}
NOTES = {
    NOC: "Os alertas e os eventos de segurança têm fontes distintas. A tabela também identifica capacidade NAT.",
    F4: "Cruze taxa, duração e destinos. O consumo de portas NAT é um indicador de capacidade.",
    C2: "Contato com um IP listado exige investigação. Confirme o horário, a porta e a tradução NAT antes de atribuir a um assinante.",
    ANALYSIS: "Os contadores de detecções usam fluxo e filtro. Confira a origem das evidências antes de concluir a triagem.",
    OUT: "Uma porta usada pelo cliente, isoladamente, não confirma abuso. A tabela de múltiplos destinos usa as últimas 48 horas.",
}


def modernize(board, uids, admin=""):
    uid = board["uid"]
    if uid not in ROWS or TAG in board.get("tags", []):
        return board
    result = deepcopy(board)
    panels = {p["id"]: p for p in result["panels"]}
    ids = [i for row in ROWS[uid] for i in row[1:]]
    if sorted(panels) != sorted(ids) or len(panels) != len(result["panels"]):
        raise ValueError("Grade personalizada em "+uid+". Confira os painéis.")
    result["title"], names = TITLES[uid]
    result.setdefault("tags", []).append(TAG)
    result["panels"] = []
    y = 0
    for height, *row in ROWS[uid]:
        width = 24 // len(row)
        for x, i in enumerate(row):
            p = panels[i]
            p["gridPos"] = dict(x=x*width, y=y, w=width, h=height)
            if i in names:
                p["title"] = names[i]
            if p["type"] == "table":
                p["options"].update(enablePagination=True, cellHeight="sm", zebraStriping=True)
                p["fieldConfig"].setdefault("overrides", []).append({
                    "matcher": {"id": "byRegexp", "options": "^(IP|IP da rede|IP remoto|IP público|Assinante / IP)$"},
                    "properties": [{"id": "custom.width", "value": 245},
                                   {"id": "custom.wrapText", "value": True}]})
            result["panels"].append(p)
        y += height
    if uid == F4:
        opt = panels[1]["options"]
        opt["content"] = opt["content"].replace("NetFlow amostrado 1:2048", "fluxos amostrados conforme o exportador").replace(
            "IP privado 100.64.x", "IP compartilhado (100.64.0.0/10)")
    if uid == NOC:
        trend = panels[6]
        trend.update(type="timeseries", options=dict(
            legend=dict(showLegend=False, displayMode="list", placement="bottom"),
            tooltip=dict(mode="single", sort="none")))
        trend["fieldConfig"]["defaults"].update(displayName="Alertas", decimals=0, min=0,
            custom=dict(drawStyle="bars", fillOpacity=75, lineWidth=0, spanNulls=False))
    for i in ((1,) if uid == NOC else (4, 5) if uid == OUT else ()):
        panels[i].update(type="stat", options=dict(colorMode="value", graphMode="none",
            textMode="value", reduceOptions=dict(values=False, calcs=["lastNotNull"], fields="")))
    if uid == C2:
        panels[4]["fieldConfig"]["defaults"].update(color=dict(mode="thresholds"),
            thresholds=dict(mode="absolute", steps=[dict(value=None, color="green"), dict(value=1, color="orange")]))
    result["panels"].append(dict(id=max(ids)+1, type="text", title="Leitura dos indicadores",
        gridPos=dict(x=0, y=ROWS[uid][0][0], w=24, h=3),
        options=dict(mode="markdown", content=NOTES[uid])))
    for p in result["panels"][len(ROWS[uid][0])-1:-1]:
        p["gridPos"]["y"] += 3
    result["panels"].sort(key=lambda p: (p["gridPos"]["y"], p["gridPos"]["x"]))
    links = result.setdefault("links", [])
    for dest, title in ((NOC, "NOC"), (F4, "Ocorrências"), (C2, "C2 e reputação")):
        url = "/d/"+dest
        if dest in uids and dest != uid and not any(link.get("url") == url for link in links):
            links.append(dict(type="link", title=title, url=url, keepTime=True, includeVars=False))
    if admin and not any(link.get("url") == admin+"/evidencias-ip" for link in links):
        links.append(dict(type="link", title="Investigar IP no Admin", url=admin+"/evidencias-ip",
                          keepTime=False, includeVars=False, targetBlank=True))
    return result
