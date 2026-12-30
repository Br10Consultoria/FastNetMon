"""Simulação no histórico registrado. Sem acesso a notificadores ou à política ativa."""
from math import isfinite
from . import attacks

FIELDS = {
    "pps": "Pico em pps ≥", "mbps": "Pico em Mbps ≥",
    "remote_ips": "IPs remotos ≥", "syn_ratio": "Fração SYN ≥ (0 a 1)",
    "local_port": "Porta local =", "remote_port": "Porta remota =",
    "minutes": "Minutos da regra F4 ≥", "combined": "Critérios F4 simultâneos ≥",
    "listed_port": "Porta da lista C2 coincide", "repeated": "Recorrência C2 na coleta",
}
LIMIT = 1000


def conditions(form):
    mode = form.get("mode","all")
    if mode not in ("all","any"):
        raise ValueError("Combinação inválida.")
    rules = []
    for i in range(1,5):
        field = form.get(f"field{i}")
        if not field:
            continue
        if field not in FIELDS or any(rule[0] == field for rule in rules):
            raise ValueError("Escolha critérios válidos e diferentes.")
        if field in ("listed_port","repeated"):
            value = True
        else:
            try:
                value = float(form.get(f"value{i}","").replace(",","."))
            except ValueError:
                raise ValueError("Informe o limite numérico de cada critério.") from None
            if (not isfinite(value) or value <= 0 or value>1e15
                    or field=="syn_ratio" and value>1
                    or field.endswith("port") and value>65535
                    or field not in ("mbps","pps","syn_ratio") and not value.is_integer()):
                raise ValueError("Limite inválido. Use um valor positivo dentro da faixa.")
        rules.append((field,value,form.get(f"not{i}")=="1"))
    if len(rules)<2:
        raise ValueError("Selecione de dois a quatro critérios.")
    return mode, rules


def signal(event, field, value):
    kind = event["detection"]
    d = event["details"]
    if field in ("listed_port","repeated"):
        info = d.get("evidencia_contato")
        if kind != "c2" or not isinstance(info,dict):
            return None
        if field=="repeated":
            flag = info.get("recorrencia_observada")
            return flag if type(flag) is bool else None
        status = info.get("situacao_porta")
        if not event.get("remote_port") or event["remote_port"] != info.get("porta_observada"):
            return None
        return {"correspondente": True, "divergente": False}.get(status)
    if field in ("local_port","remote_port"):
        return event[field]==value if event.get(field) else None
    if kind not in ("flow","filter"):
        return None
    if field=="combined":
        limits = d.get("matched_limits")
        if kind!="flow" or not isinstance(limits,list) or not limits:
            return None
        return sum(k in limits for k in ("min_pps","min_mbps","min_remote_ips","min_syn_ratio",
                                         "min_zero_port_ratio"))>=value
    if field=="minutes":
        actual = d.get("minutes") if kind=="flow" else None
    else:
        actual = event.get(field)
    if field=="syn_ratio" and event["protocol"]!="tcp":
        return None
    if type(actual) not in (float,int) or not isfinite(actual) or actual < 0:
        return None
    return actual>=value


def evaluate(event, mode, rules):
    """Ausência de dados continua desconhecida sob negação."""
    if event["detection"] not in ("flow","filter","c2"):
        return None
    values = []
    for field, value, negate in rules:
        match = signal(event,field,value)
        values.append(None if match is None else match != negate)
    decisive = mode=="any"
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def replay(q, ip, begin, end, mode, rules):
    cols = ",".join(attacks.EVENT_COLS)
    sql = ("SET STATEMENT max_statement_time=4 FOR SELECT "+cols+
           " FROM orby_attack_events WHERE event_time>=%s AND event_time<%s "
           "AND (local_ip=%s OR subscriber_ip=%s) AND detection IN ('flow','filter','c2') "
           "ORDER BY event_time DESC,event_id LIMIT 1001")
    raw = q(sql,(begin,end,ip,ip))
    if len(raw)>LIMIT:
        raise ValueError("Mais de 1.000 eventos. Escolha uma janela menor.")
    hits, unknown = [], 0
    for row in raw:
        event = attacks.decode_event(row)
        match = evaluate(event,mode,rules)
        if match is None:
            unknown += 1
        elif match:
            hits.append(event)
    return dict(total=len(raw),unknown=unknown,hits=hits,begin=begin,end=end)
