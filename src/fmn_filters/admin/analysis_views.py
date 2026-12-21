"""Visualizações pessoais seguras da Análise avançada."""
from datetime import timedelta, timezone
from zoneinfo import ZoneInfo
from urllib.parse import urlencode

from .. import flow_query as fq
from ..abuse_lookup import parse_time

PERIODS = {"15", "60", "180", "360", "1440", "custom"}


def validate_view(form, timezones):
    expr = str(form.get("expr", "")).strip()
    name = " ".join(str(form.get("view_name", "")).split())
    mode = str(form.get("mode", "dstip"))
    order = str(form.get("order", "bytes"))
    period = str(form.get("period", "60"))
    zone = str(form.get("tz", "UTC"))
    raw_limit = str(form.get("limit", "20"))
    if not 3 <= len(name) <= 80:
        raise ValueError("nome da visualização: entre 3 e 80 caracteres")
    if not expr or len(expr) > fq.MAX_EXPR:
        raise ValueError("visualização exige filtro de até 4000 caracteres")
    if mode not in fq.MODES or order not in fq.ORDERS:
        raise ValueError("ranking ou ordenação inválido")
    if period not in PERIODS or zone not in timezones:
        raise ValueError("período ou fuso inválido")
    if not raw_limit.isascii() or not raw_limit.isdecimal() or not 1 <= int(raw_limit) <= 500:
        raise ValueError("quantidade de linhas entre 1 e 500")
    start, end = None, None
    if period == "custom":
        zoneinfo = timezone.utc if zone == "UTC" else ZoneInfo(zone)
        start = parse_time(str(form.get("start", "")), zoneinfo)
        end = parse_time(str(form.get("end", "")), zoneinfo)
        if start is None or end is None or not start < end:
            raise ValueError("início/fim inválidos na visualização personalizada")
        if end - start > (timedelta(hours=6) if mode == "flows" else timedelta(hours=24)):
            raise ValueError("intervalo da visualização maior que o limite da análise")
    elif mode == "flows" and int(period) > 360:
        raise ValueError("fluxos individuais: no máximo 6 horas")
    return (name, expr, mode, order, int(raw_limit), period, zone, start, end)


def view_to_form(view):
    if not view:
        raise ValueError("visualização não encontrada")
    form = {
        "expr": view["expr"], "mode": view["mode"],
        "order": view["sort_by"], "limit": str(view["row_limit"]),
        "period": view["period"], "tz": view["tz"],
    }
    if view["period"] == "custom":
        for key, dbkey in (("start", "start_utc"), ("end", "end_utc")):
            stamp = view.get(dbkey)
            if not stamp:
                raise ValueError("visualização personalizada sem período UTC")
            zone = timezone.utc if form["tz"] == "UTC" else ZoneInfo(form["tz"])
            form[key] = stamp.replace(tzinfo=timezone.utc).astimezone(zone).strftime("%Y-%m-%d %H:%M:%S")
    return form


def slice_links(series, form, base):
    """Gera navegação GET por fatia; nenhuma consulta é executada automaticamente."""
    if not base.startswith("/analise"):
        raise ValueError("rota inválida")
    result = []
    for p in series:
        start, end = p.get("start"), p.get("end")
        if not start or not end or not start < end:
            result.append("")
            continue
        args = {
            "expr": form["expr"], "mode": form["mode"],
            "order": form["order"], "limit": form["limit"],
            "period": "custom", "tz": "UTC",
            "start": start.strftime("%Y-%m-%d %H:%M:%S"),
            "end": end.strftime("%Y-%m-%d %H:%M:%S"),
        }
        result.append(base + "?" + urlencode(args))
    return result
