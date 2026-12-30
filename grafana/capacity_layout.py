"""Catálogo de capacidade e trânsito. Somente leitura sobre fontes já provisionadas."""
from copy import deepcopy

TAG = "capacidade-v1"
HOME = "orbyflow-central"
PORTS = "orbyflow-cgnat-portas"
USERS = "orbyflow-cgnat-assinantes"
PUBLIC = "orbyflow-cgnat-observability"
SEARCH = "orbyflow-cgnat-investigacao"
BGP = "orbyflow-redes-bgp"
ASN = "orbyflow-asns-monitorados"
CDN = "orbyflow-grupos-asn"
FILES = {("orbyflow-cgnat" if uid == PUBLIC else uid)+".json": uid
         for uid in (HOME, PUBLIC, SEARCH, PORTS, USERS, BGP, ASN, CDN)}
ROWS = {
    PORTS: [(5,1,2,3,4), (8,101), (9,5,6), (10,8), (9,7,11), (10,9), (10,10)],
    USERS: [(5,1,2,3,4), (7,101), (10,5), (9,7,8), (10,6), (9,9), (9,10), (9,11), (10,12)],
    PUBLIC: [(5,8,7,20), (9,3,4), (9,1), (9,2), (9,5,6), (9,9), (9,12), (9,10),
             (9,11), (9,13), (9,14)],
    SEARCH: [(5,1), (6,2), (6,3), (9,4,5), (10,6), (10,7)],
    BGP: [(10,1,2), (9,3), (9,4)],
    ASN: [(10,1,2), (9,3), (9,4)],
    CDN: [(10,1,2), (9,5), (9,3), (9,4)],
}
GUIDE = {
    PORTS: ("A10 — Capacidade de portas por pool",
            "O último minuto disponível no período pode estar atrasado. A margem usa o protocolo mais ocupado de cada IP. Zero indica capacidade atingida ou excedida."),
    USERS: ("A10 — Consumo por assinante",
            "A série de grandes consumidores cobre apenas registros a partir de 1.000 portas. Use o filtro de assinante para os detalhes. Consumo elevado, sozinho, não comprova abuso."),
    PUBLIC: ("CGNAT — Tráfego em redes públicas",
             "Os fluxos mostram endereços na borda. Para atribuir uma conexão a um assinante, confira a tradução, o protocolo, a porta e a hora."),
    SEARCH: ("CGNAT — Investigação de saída",
             "Confira a coleta F2 e as janelas processadas antes de investigar. Janelas sobrepostas podem incluir os mesmos fluxos."),
    BGP: ("Trânsito — Redes e clientes BGP",
          "As séries usam os prefixos cadastrados hoje e excluem os três minutos mais recentes. Lacunas não comprovam queda de sessão BGP."),
    ASN: ("Trânsito — ASNs monitorados",
          "Cada ASN reúne os prefixos cadastrados. Compare os sentidos separadamente. Os volumes por minuto excluem os três minutos mais recentes."),
    CDN: ("Trânsito — Grupos ASN, CDN e uplinks",
          "Selecione o lado do fluxo para comparar os grupos. A série por uplink inclui também o tráfego fora dos grupos cadastrados."),
}
# A capacidade é por protocolo. Não somar TCP e UDP para estimar esgotamento.
POOL_SQL = """SELECT CAST(bucket_utc AS CHAR) AS `Minuto UTC`,
 COALESCE(NULLIF(pool,''),'Sem nome') AS Pool, COUNT(*) AS `IPs com uso`,
 SUM(CASE WHEN capacity=0 THEN 1 ELSE 0 END) AS `Sem capacidade informada`,
 SUM(CASE WHEN capacity>0 AND GREATEST(tcp_ports,udp_ports)*100>=80*capacity THEN 1 ELSE 0 END) AS `A partir de 80%`,
 SUM(CASE WHEN capacity>0 AND GREATEST(tcp_ports,udp_ports)*100>=95*capacity THEN 1 ELSE 0 END) AS `A partir de 95%`,
 SUM(CASE WHEN capacity>0 AND GREATEST(tcp_ports,udp_ports)>=capacity THEN 1 ELSE 0 END) AS `Esgotados`,
 MIN(CASE WHEN capacity>0 THEN GREATEST(0,CAST(capacity AS SIGNED)-CAST(GREATEST(tcp_ports,udp_ports) AS SIGNED)) END) AS `Menor margem por IP`
 FROM orby_nat_public_minute
 WHERE bucket_utc=(SELECT MAX(bucket_utc) FROM orby_nat_public_minute WHERE $__timeFilter(bucket_utc))
 GROUP BY bucket_utc,pool ORDER BY `Esgotados` DESC,`A partir de 95%` DESC,pool"""


DISTRIBUTION_SQL = """SELECT CAST(bucket_utc AS CHAR) AS `Minuto UTC`,
 COALESCE(NULLIF(pool,''),'Sem nome') AS Pool, COUNT(*) AS `IPs internos`,
 SUM(GREATEST(tcp_ports,udp_ports)<5000) AS `Abaixo de 5 mil`,
 SUM(GREATEST(tcp_ports,udp_ports) BETWEEN 5000 AND 9999) AS `5 mil a 9.999`,
 SUM(GREATEST(tcp_ports,udp_ports)>=10000) AS `10 mil ou mais`
 FROM orby_nat_heavy_minute
 WHERE bucket_utc=(SELECT MAX(bucket_utc) FROM orby_nat_heavy_minute WHERE $__timeFilter(bucket_utc))
 GROUP BY bucket_utc,pool ORDER BY `10 mil ou mais` DESC,`IPs internos` DESC,pool"""


def coverage_sql():
    return "\nUNION ALL\n".join(
        f"""SELECT '{proto}' AS Detector, CAST(MIN(bucket_end) AS CHAR) AS `Primeira UTC`,
 CAST(MAX(bucket_end) AS CHAR) AS `Última UTC`,
 TIMESTAMPDIFF(MINUTE,MAX(bucket_end),UTC_TIMESTAMP()) AS `Idade (min)`,
 (SELECT COUNT(*) FROM {table} WHERE bucket_end>UTC_TIMESTAMP()-INTERVAL 1 HOUR
 AND bucket_end<=UTC_TIMESTAMP()) AS `Janelas na última hora`
 FROM {table}""" for proto, table in (("TCP", "orby_scan_windows"), ("UDP", "orby_udp_windows")))


def table(pid, title, sql, description):
    source = dict(type="mysql", uid="orbyflow-mysql")
    return dict(id=pid, title=title, type="table", description=description, datasource=source,
                fieldConfig=dict(defaults=dict(noValue="Sem dados"), overrides=[]),
                options=dict(showHeader=True), targets=[dict(refId="A", format="table", editorMode="code",
                    datasource=source, rawQuery=True, rawSql=sql)])


def link(board, label, url, external=False):
    links = board.setdefault("links", [])
    if not any(item.get("url") == url for item in links):
        links.append(dict(type="link", title=label, url=url, keepTime=not external,
                          includeVars=False, targetBlank=external))


def update(board, uids, admin=""):
    uid = board["uid"]
    if uid not in FILES.values():
        return board
    d = deepcopy(board)
    if TAG in board.get("tags", []):
        # A troca de fabricante pode retirar os painéis A10 do catálogo.
        hidden = {"/d/"+key for key in (PORTS, USERS) if key not in uids}
        if hidden and "links" in d:
            d["links"] = [item for item in d["links"] if item.get("url") not in hidden]
        return d
    panels = {p["id"]: p for p in d["panels"]}
    if len(panels) != len(d["panels"]):
        raise ValueError("IDs repetidos em "+uid)
    if uid == HOME:
        if "orbyflow-portas-scans" in uids:
            if 101 in panels:
                raise ValueError("Central personalizada.")
            status = table(101, "Cobertura dos detectores • última hora e histórico disponível",
                           coverage_sql(), "Hora atual em UTC, independente do período selecionado. Os extremos indicam dados disponíveis. Podem existir lacunas entre eles.")
            for p in panels.values():
                p["gridPos"]["y"] += 5
            status["gridPos"] = dict(x=0, y=0, w=24, h=5)
            d["panels"].insert(0, status)
            d["refresh"] = d.get("refresh") or "5m"
        if admin:
            link(d, "Saúde e discos", admin+"/saude", True)
            link(d, "Retenção", admin+"/retencao", True)
    else:
        if uid in (BGP, ASN) and len(panels)==1 and panels.get(1, {}).get("type")=="text":
            return board
        if uid == PORTS:
            if 101 in panels:
                raise ValueError("Painel de capacidade personalizado.")
            panels[101] = table(101, "Pressão por pool • último minuto do período", POOL_SQL,
                                "Contagens cumulativas. Os IPs esgotados também entram nas colunas de 95% e 80%. A margem exclui capacidades desconhecidas.")
            for i, title in enumerate(("Maior ocupação", "IPs com uso ≥ 80%", "Portas em uso",
                                       "Soma de assinantes por IP"), 1):
                panels[i]["title"] = title
            panels[8]["title"] = "Ocupação por IP público • último minuto disponível"
        if uid == USERS:
            if 101 in panels:
                raise ValueError("Painel de assinantes personalizado.")
            panels[101] = table(101, "Distribuição dos grandes consumidores por pool", DISTRIBUTION_SQL,
                                "Último minuto com registros no período. Faixas exclusivas pelo maior consumo entre TCP e UDP. Cada IP interno entra em uma única faixa.")
            for i in (1,3,5):
                panels[i]["title"] = panels[i]["title"].replace("agora","no último minuto disponível")
        if sorted(panels) != sorted(i for row in ROWS[uid] for i in row[1:]):
            raise ValueError("Grade personalizada em "+uid+". Confira os painéis.")
        d["title"], note = GUIDE[uid]
        d["panels"] = [dict(id=102, type="text", title="Como interpretar", gridPos=dict(x=0,y=0,w=24,h=3),
                            options=dict(mode="markdown", content=note))]
        y = 3
        for height, *ids in ROWS[uid]:
            width = 24//len(ids)
            for x, i in enumerate(ids):
                p = panels[i]
                p["gridPos"] = dict(x=x*width,y=y,w=width,h=height)
                if p["type"] == "table":
                    p.setdefault("options", {}).update(enablePagination=True, cellHeight="sm", zebraStriping=True)
                if uid in (ASN, BGP) and p["type"] == "timeseries":
                    p["options"]["legend"]["placement"] = "bottom"
                d["panels"].append(p)
            y += height
        network = uid in (BGP, ASN, CDN)
        destinations = (BGP, ASN, CDN) if network else (PUBLIC, SEARCH, PORTS, USERS)
        for dest in destinations:
            if dest in uids and dest != uid:
                link(d, GUIDE[dest][0].split(" — ")[1], "/d/"+dest)
        if admin:
            if network:
                link(d, "Cadastro no Admin", admin+("/grupos-asn" if uid == CDN else "/redes-bgp"), True)
            else:
                link(d, "Pesquisar IPs e portas", admin+"/cgnat-pesquisa", True)
    d.setdefault("tags", []).append(TAG)
    return d
