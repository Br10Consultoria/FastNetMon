"""Explainable passive triage. Roles are distinct; overlapping detectors are not independent votes."""
from datetime import timedelta

def classify(ip,sections):
    roles={}
    def role(key,label):
        if key not in roles: roles[key]=dict(label=label,indicators=[],priority="Revisar evidências")
        return roles[key]
    def rows(name):
        return sections.get(name,{}).get("rows",[])
    def add(key,label,msg):
        r=role(key,label)
        if msg not in r["indicators"]: r["indicators"].append(msg)
    source="Origem observada";target="Destino observado"
    scans=set()
    for proto in ("TCP","UDP"):
        for r in rows("Varreduras "+proto+" — IP como origem ou alvo vertical"):
            if r[2] in ("horizontal","vertical"):
                if r[3]==ip: scans.add(r[0]);add("origin",source,"Padrão individual de scan "+proto+".")
                if r[2]=="vertical" and r[4]==ip: add("target",target,"Destino de padrão vertical "+proto+".")
            elif r[3]==ip:
                add("origin",source,"Auditoria de porta / SMTP: revisar política, não equivale a scan.")
    if len(scans)>=2:
        add("origin",source,"Padrões individuais em %d janelas distintas (TCP/UDP podem coincidir)."%len(scans))
        roles["origin"]["priority"]="Revisão prioritária"
    # Long windows overlap the hourly evidence: use presence, never add counts across periods.
    for name,kind_index in (("Comportamento horário — IP de origem persistente ou destino concentrado",3),("Comportamento 6/24h — janelas terminadas no período (podem começar antes)",4)):
        for r in rows(name):
            kind=r[kind_index]
            if kind=="persistent": add("origin",source,"Persistência comportamental observada; períodos podem se sobrepor.")
            if kind=="distributed": add("target",target,"Concentração de múltiplas origens; pode ser serviço legítimo.")
    if rows("Contatos C2 registrados — sem confirmação de infecção"):
        add("local","IP local / assinante","Contato C2 registrado no período. Validar porta, destino e mapeamento.")
    for r in rows("DDoS BGP — IP como destino"):
        add("target",target,"Sinal de DDoS BGP como destino; possível vítima.")
        roles["target"]["priority"]="Revisão prioritária"
    for r in rows("DDoS / regras bidirecionais — IP local ou assinante"):
        add("local","IP local / assinante","Regra bidirecional: "+str(r[1])+"; sentido "+str(r[3])+".")
        if str(r[2]).lower() in ("high","critical"):
            roles["local"]["priority"]="Revisão prioritária"
    for r in rows("Alertas passivos — IP de origem ou destino registrado"):
        if r[4]==ip: add("origin",source,"Origem em alerta passivo; verificar regra.")
        if r[5]==ip: add("target",target,"Destino em alerta passivo; verificar regra.")
    for r in rows("Reputação / C2 — comunicação registrada (saída)"):
        if ip in (r[0],r[1]):
            add("local","IP local / assinante","Comunicação registrada com endereço listado; não comprova infecção.")
        if r[2]==ip: add("listed_peer","Par remoto listado","Endereço remoto em comunicação registrada; não atribui infecção ao IP listado.")
    for r in rows("Reputação / C2 — comunicação registrada (entrada)"):
        if r[0]==ip: add("target",target,"Alvo de comunicação de endereço listado; não comprova comprometimento.")
        if r[1]==ip: add("listed_peer","Par remoto listado","Origem remota listada em comunicação registrada.")
    if rows("Blacklists ativas — estado atual"):
        add("reputation","Reputação atual","Correspondência local exata ou por prefixo; não comprova autoria ou atividade no período.")
    stale=[]
    for title in ("Saúde das fontes de reputação — estado atual","Saúde das fontes C2 — estado atual"):
        for r in rows(title):
            if str(r[2]).lower()!="ok" or not r[1]: stale.append(str(r[0]))
    limited=any(s.get("error") or s.get("limited") for s in sections.values())
    incomplete=limited or bool(stale)
    priority="Revisão prioritária" if any(r["priority"]=="Revisão prioritária" for r in roles.values()) else "Revisar evidências" if roles else "Inconclusivo — cobertura limitada" if incomplete else "Sem indicador adicional nas consultas disponíveis"
    return dict(priority=priority,roles=list(roles.values()),incomplete=incomplete,source_warnings=sorted(set(stale)),reasons=[r["label"]+": "+msg for r in roles.values() for msg in r["indicators"]])
