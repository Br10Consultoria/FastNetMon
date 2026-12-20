"""Pré-preenchimento seguro da Análise avançada a partir de links Grafana.

As URLs preparam o formulário; nunca executam consultas automaticamente.
Somente IPs literais, portas, protocolo e limites UTC são aceitos.
"""
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address

MAX_LINK_SPAN = timedelta(hours=24)
EARLIEST = datetime(2000, 1, 1, tzinfo=timezone.utc)
LATEST = datetime(2100, 1, 1, tzinfo=timezone.utc)


def prefill(args):
    """Retorna somente campos conhecidos do formulário nfdump (ou ValueError)."""
    keys = ("ip", "side", "dst_port", "proto", "from_ms", "to_ms")
    if not any(args.get(k) for k in keys):
        return {}
    side = args.get("side", "src")
    if side not in ("src", "dst"):
        raise ValueError("Lado do IP inválido no link de investigação")
    raw_ip = args.get("ip", "").strip()
    raw_port = args.get("dst_port", "").strip()
    proto = args.get("proto", "").strip().lower()
    if not raw_ip and not raw_port:
        raise ValueError("Link de investigação sem IP ou porta")
    clauses = []
    if raw_ip:
        try:
            ip = ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError("IP inválido no link de investigação") from exc
        clauses.append(side + " ip " + str(ip))
    if proto:
        if proto not in ("tcp", "udp"):
            raise ValueError("Protocolo inválido no link de investigação")
        clauses.append("proto " + proto)
    if raw_port:
        if not raw_port.isascii() or not raw_port.isdecimal() or not 1 <= int(raw_port) <= 65535:
            raise ValueError("Porta inválida no link de investigação")
        clauses.append("dst port " + str(int(raw_port)))
    start_raw, end_raw = args.get("from_ms", ""), args.get("to_ms", "")
    result = {
        "expr": " and ".join(clauses),
        "mode": "srcip" if side == "dst" else "dstip",
        "order": "flows",
        "limit": "100",
        "drilldown": True,
    }
    if start_raw or end_raw:
        if (not start_raw or not end_raw or not start_raw.isascii() or not end_raw.isascii()
                or not start_raw.isdecimal() or not end_raw.isdecimal()
                or len(start_raw) > 14 or len(end_raw) > 14):
            raise ValueError("Período inválido no link de investigação")
        try:
            start = datetime.fromtimestamp(int(start_raw) / 1000, timezone.utc)
            end = datetime.fromtimestamp(int(end_raw) / 1000, timezone.utc)
        except (ValueError, OSError, OverflowError) as exc:
            raise ValueError("Período inválido no link de investigação") from exc
        if not (EARLIEST <= start < end <= LATEST) or end - start > MAX_LINK_SPAN:
            raise ValueError("Intervalo deve ser maior que zero e no máximo 24 horas")
        result.update(
            period="custom", tz="UTC",
            start=start.strftime("%Y-%m-%d %H:%M:%S"),
            end=end.strftime("%Y-%m-%d %H:%M:%S"),
        )
    return result
