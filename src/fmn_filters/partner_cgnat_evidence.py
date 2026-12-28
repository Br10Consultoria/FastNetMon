"""Consulta de porta pública do CGNAT do parceiro a partir do Huawei NetStream.

O NAT e o bloco estático de portas estão NO MIKROTIK DO PARCEIRO.
Aqui só há evidência pós-NAT amostrada: não tentar atribuir IP privado.
Consulta limitada por IP público exato, sentido, protocolo, janela UTC e
orçamento de 45s, com filtro temporal compatível com a versão do nfdump.
"""
from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from io import StringIO
from ipaddress import ip_address
import re

from . import flow_query as fq

MAX_SPAN = timedelta(hours=1)
MAX_AGE = timedelta(days=15)
MAX_ROWS = 200
MAX_BUDGET = 45.0
COLUMNS = ("Protocolo", "IP público", "Porta pública", "IP remoto", "Porta remota",
           "Início UTC", "Fim UTC", "Flags TCP (fluxo)", "Pacotes estimados",
           "Bytes estimados", "Interface entrada", "Interface saída")


def _port(value, required=False):
    value = str(value or "").strip()
    if not value and not required:
        return None
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("porta deve ser um número de 1 a 65535")
    return int(value)


def _ipv4(value, required=False):
    value = str(value or "").strip()
    if not value and not required:
        return None
    try:
        addr = ip_address(value)
    except ValueError as exc:
        raise ValueError("informe um endereço IPv4 público válido") from exc
    if addr.version != 4 or not addr.is_global:
        raise ValueError("informe um endereço IPv4 público válido")
    return str(addr)


def parse(form, now=None):
    """Tudo em UTC. IP/porta/protocolo são necessários para atribuição NAT."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc).replace(tzinfo=None)
    ip = _ipv4(form.get("ip"), required=True)
    proto = str(form.get("protocol", "")).lower()
    direction = str(form.get("direction", "")).lower()
    mode = str(form.get("mode", "ports"))
    if proto not in ("tcp", "udp"):
        raise ValueError("selecione TCP ou UDP; as faixas estáticas podem variar por protocolo")
    if direction not in ("out", "in"):
        raise ValueError("sentido deve ser saída ou entrada")
    if mode not in ("ports", "flows"):
        raise ValueError("modo de consulta inválido")
    try:
        start = datetime.strptime(str(form.get("start") or ""), "%Y-%m-%dT%H:%M")
        end = datetime.strptime(str(form.get("end") or ""), "%Y-%m-%dT%H:%M")
    except ValueError as exc:
        raise ValueError("início/fim devem estar em UTC, no formato AAAA-MM-DD HH:MM") from exc
    if not timedelta(0) < end-start <= MAX_SPAN:
        raise ValueError("intervalo deve ser maior que zero e no máximo 60 minutos")
    if end > now + timedelta(minutes=1) or start < now - MAX_AGE:
        raise ValueError("período fora da retenção de 15 dias ou no futuro")
    return {
        "ip": ip, "protocol": proto, "direction": direction, "mode": mode,
        "start": start, "end": end,
        "public_port": _port(form.get("public_port")),
        "remote_ip": _ipv4(form.get("remote_ip")),
        "remote_port": _port(form.get("remote_port")),
    }


def evidence_link(ip, protocol, start, end, remote_ip="", remote_port="", *, contact=False):
    """Parâmetros GET somente para preencher relatório público; nunca executa consulta.

    Scan: janela original fechada. C2: último intervalo de até 60 min da
    evidência agregada, incluindo o último minuto observado.
    """
    try:
        def utc_minute(value):
            d = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
            if d.tzinfo is not None:
                d = d.astimezone(timezone.utc).replace(tzinfo=None)
            return d.replace(second=0, microsecond=0)
        a, b = utc_minute(start), utc_minute(end)
        if contact:
            b += timedelta(minutes=1)
            a = max(a, b - MAX_SPAN)
        values = {"ip": _ipv4(ip, required=True), "protocol": str(protocol).lower(),
                  "direction": "out", "mode": "flows",
                  "start": a.isoformat(timespec="minutes"), "end": b.isoformat(timespec="minutes"),
                  "remote_ip": _ipv4(remote_ip) or "",
                  "remote_port": _port(remote_port) or "" if str(remote_port or "") != "0" else ""}
        parse(values, now=b)
        return {"report_" + k: v for k, v in values.items() if k != "mode"}
    except (ValueError, TypeError, OverflowError):
        return {}


def expression(o):
    """O IP público do parceiro é de origem na saída, destino na entrada."""
    pub = "src" if o["direction"] == "out" else "dst"
    remote = "dst" if o["direction"] == "out" else "src"
    clauses = [f"{pub} ip {o['ip']}", f"proto {o['protocol']}"]
    if o["public_port"] is not None:
        clauses.append(f"{pub} port {o['public_port']}")
    if o["remote_ip"]:
        clauses.append(f"{remote} ip {o['remote_ip']}")
    if o["remote_port"] is not None:
        clauses.append(f"{remote} port {o['remote_port']}")
    return " and ".join(clauses)


def _time_arg(o):
    def stamp(x):
        return x.strftime("%Y/%m/%d.%H:%M:%S")
    return stamp(o["start"]) + "-" + stamp(o["end"])


def time_filter(o, version):
    """Preserva o recorte estrito do -t legado (início > start e fim < end).

    No nfdump 1.8, -t seleciona arquivos pela data do nome, não fluxos.
    A seleção de arquivos do OrbyFlow continua independente, por mtime UTC.
    O processo nfdump executa com TZ=UTC em flow_query._run.
    """
    expr = expression(o)
    if version < (1, 8, 0):
        return ["-t", _time_arg(o)], expr
    first = o["start"].strftime("%Y-%m-%dT%H:%M:%S")
    last = o["end"].strftime("%Y-%m-%dT%H:%M:%S")
    return [], f"({expr}) and first seen > {first} and last seen < {last}"


def _int(row, key):
    raw = str(row.get(key, "0") or "0").strip()
    try:
        n = Decimal(raw)
        if not n.is_finite() or n < 0 or n != n.to_integral_value():
            raise ValueError("contador do nfdump não inteiro ou negativo")
        return int(n)
    except InvalidOperation as exc:
        raise ValueError("contador do nfdump inválido") from exc


def report(o, flow_dir, lock_path=None):
    """nfdump somente leitura. Top N por bytes, sem alegar cobertura completa."""
    import fcntl
    import time
    from pathlib import Path
    flow_dir = Path(flow_dir)
    files = fq.select_files(flow_dir, o["start"], o["end"], slack=300)
    outcome = {
        "query": o, "files": len(files), "rows": [], "columns": [],
        "expr": expression(o), "limited": True,
        "note": ("Evidência Huawei/NetStream pós-NAT, potencialmente amostrada. "
                 "A lista contém somente os principais registros/portas por volume; "
                 "não é um inventário completo nem comprova uso exclusivo do IP/porta. "
                 "O IP privado e o assinante devem ser determinados pelo parceiro "
                 "usando seu mapeamento estático vigente no horário UTC."),
    }
    if not files:
        outcome["note"] += " Nenhum arquivo fechado foi encontrado no período."
        return outcome
    lock = None
    if lock_path:
        lock = open(lock_path, "a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            lock.close()
            raise fq.QueryError("outra análise nfdump está em andamento") from exc
    start = time.monotonic()
    try:
        temporal, expr = time_filter(o, fq.nfdump_version(fq.NFDUMP))
        rng = ["-R", "%s/%s:%s" % (flow_dir, files[0], files[-1])] + temporal
        outcome["expr"] = expr
        if o["mode"] == "ports":
            side = "srcport" if o["direction"] == "out" else "dstport"
            args = rng + ["-o", "csv", "-s", side + "/bytes",
                          "-n", str(MAX_ROWS), outcome["expr"]]
            data = fq._run(args, MAX_BUDGET)
            rows, _ = fq._csv_blocks(data)
            outcome["columns"] = ("Porta pública", "Protocolo", "Registros de fluxo",
                                  "Pacotes estimados", "Bytes estimados", "PPS média", "Mbps média")
            duration = (o["end"] - o["start"]).total_seconds()
            for r in rows[:MAX_ROWS]:
                port = _port(r.get("val"))
                if port is None:
                    continue
                pk, byt = _int(r, "pkt"), _int(r, "byt")
                outcome["rows"].append({
                    "Porta pública": port, "Protocolo": o["protocol"].upper(),
                    "Registros de fluxo": _int(r, "fl"),
                    "Pacotes estimados": pk, "Bytes estimados": byt,
                    "PPS média": round(pk / duration, 2),
                    "Mbps média": round(byt * 8 / duration / 1e6, 4),
                })
        else:
            args = rng + ["-o", fq.record_output(), "-s", "record/bytes",
                          "-n", str(MAX_ROWS), outcome["expr"]]
            data = fq._run(args, MAX_BUDGET - min(time.monotonic()-start, MAX_BUDGET-1))
            rows, _ = fq._csv_blocks(data)
            outcome["columns"] = COLUMNS
            for r in rows[:MAX_ROWS]:
                public_side = "sa" if o["direction"] == "out" else "da"
                port_side = "sp" if o["direction"] == "out" else "dp"
                remote_side = "da" if o["direction"] == "out" else "sa"
                remote_port = "dp" if o["direction"] == "out" else "sp"
                # Não inventar porta se CSV/NetStream não retornou cabeçalho L4.
                if not r.get(port_side):
                    continue
                if str(r.get(public_side, "")).strip() != o["ip"]:
                    raise ValueError("registro nfdump com IP público inesperado")
                outcome["rows"].append({
                    "Protocolo": o["protocol"].upper(),
                    "IP público": o["ip"], "Porta pública": _port(r[port_side]),
                    "IP remoto": str(r.get(remote_side, "")).strip(),
                    "Porta remota": str(r.get(remote_port, "")).strip() or "—",
                    "Início UTC": str(r.get("ts", "")),
                    "Fim UTC": str(r.get("te", "")),
                    "Flags TCP (fluxo)": str(r.get("flg", "")).replace(".", ""),
                    "Pacotes estimados": _int(r, "ipkt"),
                    "Bytes estimados": _int(r, "ibyt"),
                    "Interface entrada": str(r.get("in", "")),
                    "Interface saída": str(r.get("out", "")),
                })
    finally:
        if lock:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
    return outcome


# A interface apresenta somente o necessário para o parceiro identificar
# a faixa estática; não confundir porta pública com porta remota.
COMPACT_COLUMNS = ("IP público", "Porta pública", "Data/hora UTC", "Tráfego")


def compact_report(outcome):
    if outcome["query"]["mode"] != "flows":
        raise ValueError("relatório simples exige registros com porta e horário")
    records = []
    for row in outcome["rows"]:
        start = str(row.get("Início UTC", "")).strip()
        end = str(row.get("Fim UTC", "")).strip()
        port = row.get("Porta pública")
        if not start or not end or not port:
            continue
        packets = int(row["Pacotes estimados"])
        nbytes = int(row["Bytes estimados"])
        # Volume em MB decimais (1 MB = 1.000.000 bytes), não taxa Mbps.
        # Usar Decimal evita imprecisão para contadores grandes do NetStream.
        volume_mb = Decimal(nbytes) / Decimal(1_000_000)
        # Em fluxos pequenos, preservar os dígitos para não exibir
        # incorretamente 0,000 MB quando houve tráfego observado.
        decimals = 6 if 0 < volume_mb < Decimal("0.001") else 3
        mb_pt = f"{volume_mb:,.{decimals}f}".replace(",", "_").replace(".", ",").replace("_", ".")
        packets_pt = f"{packets:,}".replace(",", ".")
        packet_label = "pacote estimado" if packets == 1 else "pacotes estimados"
        records.append({
            "IP público": outcome["query"]["ip"],
            "Porta pública": port,
            "Data/hora UTC": start + " até " + end,
            "Tráfego": f"{mb_pt} MB / {packets_pt} {packet_label}",
        })
    return {**outcome, "columns": COMPACT_COLUMNS, "rows": records}


def export_compact_csv(outcome):
    """CSV de quatro colunas, com protocolo/sentido no nome do arquivo."""
    if tuple(outcome["columns"]) != COMPACT_COLUMNS:
        raise ValueError("relatório simples inválido para exportação")
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow(COMPACT_COLUMNS)
    for row in outcome["rows"]:
        writer.writerow((row["IP público"], row["Porta pública"],
                         row["Data/hora UTC"], row["Tráfego"]))
    return "\ufeff" + stream.getvalue()


def export_csv(outcome):
    """CSV para encaminhar ao parceiro; não contém identificação privada."""
    stream = StringIO(newline="")
    writer = csv.writer(stream, delimiter=";")
    writer.writerow(("OrbyFlow - evidências pós-NAT amostradas",))
    writer.writerow(("IP público", outcome["query"]["ip"], "Sentido", outcome["query"]["direction"],
                     "Protocolo", outcome["query"]["protocol"]))
    writer.writerow(("Início UTC", outcome["query"]["start"].isoformat(),
                     "Fim UTC", outcome["query"]["end"].isoformat()))
    writer.writerow(("ATENÇÃO", outcome["note"]))
    writer.writerow(outcome["columns"])

    def safe(v):
        val = str(v if v is not None else "")
        return "'" + val if val.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else val

    for row in outcome["rows"]:
        writer.writerow([safe(row.get(k, "")) for k in outcome["columns"]])
    return "\ufeff" + stream.getvalue()
