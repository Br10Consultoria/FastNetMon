"""Visualizações pessoais seguras da Análise avançada."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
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


# Snapshot é somente o que já foi apresentado na interface; não guarda
# NetFlow bruto, certificados, credenciais ou o banco da instalação.
SNAPSHOT_LIMIT_BYTES = 1_000_000
RECENT_MAX_AGE = timedelta(minutes=30)
SNAPSHOT_MAX_AGE = timedelta(days=15)


def signature(form):
    """Assinatura estável da consulta exibida (sem incluir token CSRF ou nome)."""
    keys = ("expr", "mode", "order", "limit", "period", "tz")
    data = {k: str(form.get(k, "")).strip() for k in keys}
    if data["period"] == "custom":
        data["start"] = str(form.get("start", "")).strip()
        data["end"] = str(form.get("end", "")).strip()
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _encoded_dt(value):
    return value.isoformat() if isinstance(value, datetime) else value


def snapshot_result(result, form, now=None):
    """Serializa apenas o resultado limitado já calculado pelo nfdump.

    O salvamento posterior da visualização reutiliza essa cópia se a
    assinatura corresponder; não executa outra consulta no POST de salvar.
    """
    captured = now or datetime.now(timezone.utc)
    payload = {
        "version": 1,
        "captured_at": captured.astimezone(timezone.utc).isoformat(),
        "signature": signature(form),
        "result": {
            "mode": result.mode, "order": result.order,
            "expr": result.expr, "expanded": result.expanded,
            "start": _encoded_dt(result.start), "end": _encoded_dt(result.end),
            "files": result.files, "columns": result.columns,
            "rows": result.rows[:500], "summary": result.summary,
            "series": [{k: _encoded_dt(v) for k, v in item.items()}
                       for item in result.series[:60]],
            "notes": result.notes, "elapsed": result.elapsed,
        }
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(encoded.encode("utf-8")) > SNAPSHOT_LIMIT_BYTES:
        raise ValueError("resultado grande demais para histórico (limite 1 MB)")
    return encoded


def restore_snapshot(raw, expected_signature=None, now=None, max_age=SNAPSHOT_MAX_AGE):
    """Reconstrói um resultado estático, sem executar consultas de fluxo."""
    if not raw or len(raw.encode("utf-8")) > SNAPSHOT_LIMIT_BYTES:
        raise ValueError("resultado salvo ausente ou maior que o limite")
    try:
        payload = json.loads(raw)
        if payload["version"] != 1:
            raise ValueError("versão de histórico incompatível")
        if expected_signature is not None and payload["signature"] != expected_signature:
            raise ValueError("histórico não corresponde ao filtro salvo")
        capture = datetime.fromisoformat(payload["captured_at"])
        if capture.tzinfo is None:
            raise ValueError("horário de captura sem fuso")
        age = (now or datetime.now(timezone.utc)) - capture.astimezone(timezone.utc)
        if age > max_age or age < -timedelta(minutes=2):
            raise ValueError("histórico expirado ou horário inválido")
        src = payload["result"]
        if (not isinstance(src["rows"], list) or len(src["rows"]) > 500 or
                not isinstance(src["series"], list) or len(src["series"]) > 60):
            raise ValueError("quantidade de linhas ou pontos inválida")
        result = fq.Result(
            mode=src["mode"], order=src["order"], expr=src["expr"],
            expanded=src["expanded"],
            start=datetime.fromisoformat(src["start"]),
            end=datetime.fromisoformat(src["end"]),
            files=src["files"],
            columns=src["columns"],
            rows=src["rows"],
            summary=src["summary"],
            notes=src["notes"],
            elapsed=src["elapsed"],
        )
        result.series = [{k: datetime.fromisoformat(v) if k in ("t", "start", "end") else v
                          for k, v in row.items()} for row in src["series"]]
        for row in result.rows:
            row.setdefault("_tags", {})
        return result, capture.astimezone(timezone.utc)
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError, OverflowError) as exc:
        raise ValueError("histórico salvo inválido ou incompatível") from exc
