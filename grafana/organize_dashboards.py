"""Organiza navegação e consolida dashboards sem alterar consultas originais."""
import argparse,copy,json,os,re
from urllib.parse import urlsplit
from pathlib import Path
from html import escape
if __package__:
    from . import capacity_layout
    from .operations_layout import layout
    from .noc_soc_layout import modernize
else:
    import capacity_layout
    from operations_layout import layout
    from noc_soc_layout import modernize
ROOT=Path(__file__).resolve().parents[1]
A10={"orbyflow-cgnat-portas.json","orbyflow-cgnat-assinantes.json"}
DETAIL={"orbyflow-huawei-live.json","orbyflow-ip-analytics.json"}
GROUPS=[
("Tráfego e capacidade",["orbyflow-huawei-consolidado.json","orbyflow-portas-scans.json","orbyflow-grupos-asn.json","orbyflow-mikrotik-ip-analytics.json"]),
("Redes e trânsito BGP",["orbyflow-redes-bgp.json","orbyflow-asns-monitorados.json"]),
("Segurança e investigação",["orbyflow-overview.json","orbyflow-f4-ataques.json","orbyflow-analise-ataques.json","orbyflow-ataques-originados.json","orbyflow-alarmes.json","orbyflow-c2-botnets.json","orbyflow-reputacao.json"]),
("CGNAT",["orbyflow-cgnat-netmap.json","orbyflow-cgnat-investigacao.json","orbyflow-cgnat.json","orbyflow-cgnat-portas.json","orbyflow-cgnat-assinantes.json"]),
("Detalhes Huawei (legado)",["orbyflow-huawei-live.json","orbyflow-ip-analytics.json"])]

def read(path):
    return json.loads(path.read_text(encoding="utf-8"))
def write(path,data):
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
def source(name,ch):
    p=ROOT/"grafana"/"dashboards-clickhouse"/name
    return p if ch and p.exists() else ROOT/"grafana"/"dashboards"/name

def consolidate(ch):
    boards=[read(source(n,ch)) for n in ("orbyflow-huawei-live.json","orbyflow-ip-analytics.json")]
    d=copy.deepcopy(boards[0])
    d.update(id=None,editable=False,uid="orbyflow-huawei-consolidado",title="Huawei — Tráfego, IPs, ASN e GeoIP",tags=["orbyflow","huawei","trafego","asn","geoip"],version=1,panels=[])
    d["description"]="Consolidação dos dois dashboards Huawei. Consultas e escopo originais preservados; nem todos os painéis usam a mesma face de observação. Para uma face por sentido use Portas, scans e investigação."
    y=0;idx=1;seen=set()
    for board in boards:
        row={"id":idx,"type":"row","title":board["title"],"collapsed":True,"panels":[],"gridPos":{"x":0,"y":y,"w":24,"h":1}}
        d["panels"].append(row)
        idx+=1;y+=1
        for p in sorted(board["panels"],key=lambda p:(p["gridPos"]["y"],p["gridPos"]["x"])):
            key=(p["type"],json.dumps(p.get("targets",[]),sort_keys=True))
            if key in seen: continue
            seen.add(key)
            p=copy.deepcopy(p);p["id"]=idx;idx+=1
            p["gridPos"]["y"]+=y
            row["panels"].append(p)
    return d

def validated_admin_url(url):
    """Publicar link somente quando endereço HTTPS foi explicitamente informado."""
    if not url:
        return ""
    if not isinstance(url,str) or len(url)>240 or any(c.isspace() or ord(c)<32 or ord(c)==127 or ord(c)==92 or c in "<>()[]" for c in url):
        raise ValueError("URL do painel administrativo inválida")
    p=urlsplit(url)
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ValueError("Informe URL HTTPS absoluta, sem login, query ou fragmento")
    try:
        if p.port is not None and not 1<=p.port<=65535:
            raise ValueError("porta inválida")
    except ValueError as exc:
        raise ValueError("porta da URL administrativa inválida") from exc
    if p.path and (not p.path.startswith("/") or ".." in p.path):
        raise ValueError("caminho da URL administrativa inválido")
    return url.rstrip("/")


def organize(directory,output,ch,vendor,admin_url="",mikrotik_active=True):
    admin_url=validated_admin_url(admin_url)
    output.mkdir(parents=True,exist_ok=True)
    available={}
    for _,files in GROUPS:
        for name in files:
            if name=="orbyflow-huawei-consolidado.json": continue
            p=directory/name
            if not p.exists(): continue
            d=read(p)
            d["editable"]=False  # painéis gerenciados são atualizados pelo deploy, não pela UI
            if name in A10:
                d["title"]=("A10 — "+d["title"])
                d["title"]=d["title"].replace("A10 — A10 — ","A10 — ")
                d["description"]="Requer telemetria NAT A10 homologada. Não identifica assinantes MikroTik. "+d.get("description","").split("Requer telemetria NAT A10 homologada. Não identifica assinantes MikroTik. ")[-1]
            if name=="orbyflow-cgnat.json":
                d["title"]="CGNAT — Redes públicas e baseline (NetFlow)"
                for panel in d.get("panels",[]):
                    panel["title"]=panel.get("title","").replace("A10 CGNAT - ","CGNAT - ").replace("A10 - ","CGNAT - ")
                d["description"]="Observação de pools e redes por NetFlow; não é associação de portas NAT a assinantes."
            if name=="orbyflow-f4-ataques.json":
                # O F4 grava sinais dos detectores, nao vereditos humanos.
                rename={
                    "Ataque RECEBIDOS no período":"Detecções recebidas no período",
                    "Ataque ORIGINADOS no período":"Detecções originadas no período",
                    "Eventos de ataque detectados":"Sinais de segurança registrados",
                }
                for panel in d.get("panels",[]):
                    panel["title"]=rename.get(panel.get("title"),panel.get("title"))
            if name=="orbyflow-mikrotik-ip-analytics.json":
                d["tags"]=[x for x in d.get("tags",[]) if x!="huawei"]+["mikrotik"]
                d["tags"]=list(dict.fromkeys(d["tags"]))
            d["links"]=[l for l in d.get("links",[]) if l.get("url")!="/d/orbyflow-central"]
            d["links"].insert(0,{"type":"link","title":"Central OrbyFlow","url":"/d/orbyflow-central","keepTime":True,"includeVars":False})
            available[name]=d
    # Link the managed NETMAP board from security dashboards without changing
    # their original detection engine or claiming private F4/NAT coverage.
    for name in ("orbyflow-cgnat-investigacao.json","orbyflow-cgnat.json",
                 "orbyflow-f4-ataques.json","orbyflow-analise-ataques.json",
                 "orbyflow-ataques-originados.json","orbyflow-portas-scans.json",
                 "orbyflow-c2-botnets.json"):
        if name not in available: continue
        d=available[name]
        d["links"]=[l for l in d.get("links",[]) if l.get("url")!="/d/orbyflow-cgnat-netmap"]
        if "orbyflow-cgnat-netmap.json" in available:
            d["links"].append({"type":"link","title":"NETMAP — investigação CGNAT",
                "url":"/d/orbyflow-cgnat-netmap","keepTime":True,"includeVars":False})
    # A Central lista as telas operacionais sem repetir os mesmos eventos.
    # Dashboards complementares permanecem provisionados e acessiveis por
    # links do dashboard principal (sem deletar JSONs, consultas ou historico).
    if "orbyflow-f4-ataques.json" in available:
        main=available["orbyflow-f4-ataques.json"]
        for name,label in (
            ("orbyflow-analise-ataques.json","Vetores e analise aprofundada"),
            ("orbyflow-ataques-originados.json","Somente ataques originados"),
            ("orbyflow-overview.json","Visao geral de trafego e defesa")):
            if name in available:
                url="/d/"+available[name]["uid"]
                if not any(link.get("url")==url for link in main.get("links",[])):
                    main["links"].append({"type":"link","title":label,"url":url,
                                          "keepTime":True,"includeVars":False})
    available["orbyflow-huawei-consolidado.json"]=consolidate(ch)
    available["orbyflow-huawei-consolidado.json"]["links"]=[{"type":"link","title":"Central OrbyFlow","url":"/d/orbyflow-central","keepTime":True}]
    uids = {d["uid"] for d in available.values()}
    visible = {d["uid"] for name,d in available.items() if name not in A10 or vendor=="a10"}
    for name,d in available.items():
        updated = modernize(layout(d, uids, admin_url), uids, admin_url)
        write(output/name,capacity_layout.update(updated, visible, admin_url))
    home={"id":None,"uid":"orbyflow-central","title":"00 — Central OrbyFlow","tags":["orbyflow","central"],"schemaVersion":39,"version":1,"editable":False,"timezone":"browser","time":{"from":"now-1h","to":"now"},"refresh":"","panels":[]}
    y=0
    for group,files in GROUPS:
        if group.startswith("Detalhes"): continue
        lines=[]
        for name in files:
            # Oculta somente o atalho da Central, nao o dashboard
            # provisionado nem seus dados/consultas originais.
            if group=="Segurança e investigação" and name in (
                "orbyflow-overview.json","orbyflow-analise-ataques.json",
                "orbyflow-ataques-originados.json"):
                continue
            if name not in available or (name in A10 and vendor != "a10") or (name=="orbyflow-mikrotik-ip-analytics.json" and not mikrotik_active): continue
            d=available[name]
            lines.append("- ["+d["title"]+"](/d/"+d["uid"]+")")
        if group=="Segurança e investigação":
            if admin_url:
                lines.insert(0,"- [Consultas rápidas — filtros salvos, IP e período]("+admin_url+"/analise/rapida)")
                lines.insert(1,"- [Análise avançada — nfdump]("+admin_url+"/analise)")
            else:
                lines.insert(0,"**Consultas rápidas / Análise avançada:** no painel administrativo autenticado do OrbyFlow"
                             " (porta HTTPS 8443 por padrão). Configure o link em `setup-dashboard-catalog.sh --admin-url URL_HTTPS`.")
        if group=="CGNAT" and vendor=="mikrotik":
            lines.append("\n**MikroTik:** investigação NETMAP usa fluxos Huawei e mapeamento revisado, quando configurado. Os painéis NAT A10 não se aplicam a este modo. Consulte a cobertura NETMAP e o painel administrativo autorizado.")
        if group=="CGNAT" and vendor=="unknown":
            lines.append("\nFabricante não definido: painéis exclusivos A10 ocultos até confirmar o equipamento CGNAT.")
        if lines:
            home["panels"].append({"id":len(home["panels"])+1,"type":"text","title":group,"gridPos":{"x":0,"y":y,"w":24,"h":max(4,len(lines)+2)},"options":{"mode":"markdown","content":"\n".join(lines)}});y+=max(4,len(lines)+2)
    write(output/"orbyflow-central.json",capacity_layout.update(layout(home, uids, admin_url), visible, admin_url))
    return available

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--directory",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--clickhouse",action="store_true");p.add_argument("--vendor",choices=("a10","mikrotik","hillstone","none","unknown"),default="unknown")
    p.add_argument("--admin-url",default="",help="endereço HTTPS público ou interno do painel admin, opcional")
    p.add_argument("--mikrotik-inactive",action="store_true",help="oculta link de coletor MikroTik quando inativo")
    a=p.parse_args();organize(a.directory,a.output,a.clickhouse,a.vendor,a.admin_url,not a.mikrotik_inactive)
if __name__=="__main__": main()
