"""Analise avancada: consultas nfdump com filtro manual sobre os arquivos nfcapd guardados.

Sintaxe de filtro = nfdump (ip/net/port/proto/flags/as/if/bytes/packets/duration...), mais atalhos
do provedor, expandidos a partir da configuracao:

  @rede  @src_rede  @dst_rede        blocos publicos (IPv4 e IPv6)
  @pools @src_pools @dst_pools       pools CGNAT
  @assinantes @src_assinantes @dst_assinantes   rede privada pre-NAT
  @infra                             infraestrutura (roteadores, coletor...)

O filtro vai para o nfdump como UM argumento (sem shell); o nfdump valida a sintaxe.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import fcntl
from functools import lru_cache
import io
from ipaddress import ip_address, ip_network
from html import escape as html_escape
import os
from pathlib import Path
import re
import subprocess
import time

from .protocols import proto_name

def resolve_nfdump(configured=None):
    """ORBYMON_NFDUMP explicito; sem ele, o build local corrigido (/usr/local/bin) antes do pacote da distro.
    Alarmes, analise automatica e ingestao (PATH do systemd) passam a ler os arquivos com o mesmo binario."""
    configured = os.environ.get("ORBYMON_NFDUMP") if configured is None else configured
    if configured:
        return configured
    for candidate in ("/usr/local/bin/nfdump", "/usr/bin/nfdump"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return "/usr/bin/nfdump"


NFDUMP = resolve_nfdump()
MAX_EXPR = 4000
MAX_WINDOW = timedelta(hours=24)
MAX_WINDOW_FLOWS = timedelta(hours=6)
SERIES_POINTS = 60
TIME_BUDGET = 45.0

MODES = {   # nome: (rotulo, argumento -s do nfdump ou None para fluxos brutos)
    "dstip": ("IP de destino", "dstip"),
    "srcip": ("IP de origem", "srcip"),
    "ip": ("IP (origem ou destino)", "ip"),
    "dstport": ("Porta de destino", "dstport"),
    "srcport": ("Porta de origem", "srcport"),
    "proto": ("Protocolo", "proto"),
    "srcas": ("AS de origem", "srcas"),
    "dstas": ("AS de destino", "dstas"),
    "srcgeo": ("País de origem (GeoDB)", "srcgeo"),
    "dstgeo": ("País de destino (GeoDB)", "dstgeo"),
    "srcnet24": ("Rede de origem IPv4 /24", None),
    "dstnet24": ("Rede de destino IPv4 /24", None),
    "tcpflags": ("Flags TCP observadas (grupos sobrepostos)", None),
    "inif": ("Interface de entrada", "inif"),
    "outif": ("Interface de saída", "outif"),
    "record": ("Conversas (origem, destino, portas)", "record"),
    "pair": ("Pares de IP (origem → destino)", "record"),
    "flows": ("Fluxos individuais (maiores)", None),
}
ORDERS = ("bytes", "packets", "flows", "bps", "pps", "bpp")
SERVICES = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 69: "tftp",
            80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 137: "netbios", 143: "imap", 161: "snmp",
            179: "bgp", 389: "ldap/cldap", 443: "https", 445: "smb", 465: "smtps", 500: "ike", 514: "syslog",
            587: "submission", 853: "dns-tls", 993: "imaps", 995: "pop3s", 1194: "openvpn", 1433: "mssql",
            1723: "pptp", 1900: "ssdp", 2323: "telnet-alt", 3306: "mysql", 3389: "rdp", 3478: "stun",
            3702: "ws-discovery", 4500: "ipsec-nat", 5060: "sip", 5353: "mdns", 5900: "vnc", 6379: "redis",
            8080: "http-alt", 8291: "winbox", 8443: "https-alt", 10001: "ubiquiti", 11211: "memcached",
            19: "chargen", 27017: "mongodb"}


class QueryError(ValueError):
    pass


# ------------------------------------------------------------------ atalhos do provedor
def macros(cfg, profile):
    groups = {
        "rede": list(profile["protected_cidrs"]) + list(cfg.get("ipv6_protected_cidrs", [])),
        "pools": list(profile["cgnat_pools"]),
        "assinantes": list(profile.get("inside_private_cidrs", [])),
        "infra": list(cfg.get("extra_infrastructure_cidrs", [])),
    }
    out = {}
    for name, nets in groups.items():
        for prefix, word in (("", "net"), ("src_", "src net"), ("dst_", "dst net")):
            out[prefix + name] = "(" + " or ".join("%s %s" % (word, n) for n in nets) + ")" if nets else None
    return out


def expand(expr: str, table: dict) -> str:
    expr = (expr or "").strip()
    if not expr:
        raise QueryError("informe um filtro (use 'any' para todo o tráfego)")
    if len(expr) > MAX_EXPR or re.search(r"[\x00-\x08\x0a-\x1f\x7f`$\\;|<>]", expr):
        raise QueryError("filtro com caracteres não permitidos ou longo demais")

    def repl(m):
        name = m.group(1).lower()
        if name not in table:
            raise QueryError("atalho desconhecido: @%s (use %s)" % (name, ", ".join("@" + k for k in sorted(table))))
        if table[name] is None:
            raise QueryError("@%s está vazio na configuração (página Rede)" % name)
        return table[name]
    expr = re.sub(r"\bproto\s+(icmpv6|ipv6-icmp)\b", "proto 58", expr, flags=re.I)   # nome usado no OrbyFlow
    return re.sub(r"@([A-Za-z_]+)", repl, expr)


# ------------------------------------------------------------------ arquivos
def select_files(flow_dir, start: datetime, end: datetime, slack=60):
    """Arquivos nfcapd fechados dentro de [start, end] (pela data de modificacao = fim do intervalo)."""
    t0 = start.replace(tzinfo=timezone.utc).timestamp()
    t1 = end.replace(tzinfo=timezone.utc).timestamp() + slack
    files = []
    with os.scandir(flow_dir) as it:
        for e in it:
            if e.name.startswith("nfcapd.20") and e.name[7:].isdigit() and e.is_file():
                m = e.stat().st_mtime
                if t0 <= m <= t1:
                    files.append(e.name)
    return sorted(files)


def chunks(items, n):
    if not items:
        return []
    size = max(1, -(-len(items) // n))
    return [items[i:i + size] for i in range(0, len(items), size)]


# ------------------------------------------------------------------ execucao
@dataclass
class Result:
    mode: str
    order: str
    expr: str
    expanded: str
    start: datetime
    end: datetime
    files: int
    columns: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    series: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    elapsed: float = 0.0


def _run(args, timeout):
    env = {"TZ": "UTC", "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    geodb = os.environ.get("ORBYMON_NFDUMP_GEODB") or os.environ.get("NFGEODB")
    if geodb and Path(geodb).is_file():
        env["NFGEODB"] = geodb
    cache_key = None

    if os.environ.get("ORBYMON_QUERY_CACHE_DIR"):
        from . import query_result_cache as qcache

        cache_key = qcache.key(args, NFDUMP, env)

        if cache_key is not None:
            cached = qcache.read(cache_key)

            if cached is not None:
                return cached

    from . import query_slots

    try:
        with query_slots.acquire(max(1.0, timeout)) as remaining:
            cp = subprocess.run(
                ["nice", "-n", "10", NFDUMP] + args,
                capture_output=True,
                text=True,
                timeout=remaining,
                env=env
            )
    except query_slots.SlotUnavailable as exc:
        raise QueryError(str(exc)) from exc
    except subprocess.TimeoutExpired:
        raise QueryError("consulta passou do tempo limite: reduza o período ou deixe o filtro mais específico")
    except FileNotFoundError:
        raise QueryError("nfdump não encontrado em %s" % NFDUMP)
    if cp.returncode != 0:
        msg = (cp.stderr or cp.stdout).strip().splitlines()
        raise QueryError("nfdump: " + (msg[0] if msg else "erro %d" % cp.returncode)[:300])
    if cache_key is not None and not cp.stderr:
        if qcache.key(args, NFDUMP, env) == cache_key:
            qcache.store(cache_key, cp.stdout)

    return cp.stdout


# nfdump >= 1.7.5: CSV configuravel, sem rodape Summary. Solicitar todos
# os campos necessarios (o CSV padrao novo omite interfaces, flags e ASNs).
_RECORD_CSV = "csv:%ts,%te,%td,%sa,%da,%sp,%dp,%pr,%flg,%stos,%ipkt,%ibyt,%in,%out,%sas,%das"
_RECORD_ALIASES = {
    "firstSeen": "ts", "lastSeen": "te", "duration": "td",
    "srcAddr": "sa", "dstAddr": "da", "srcPort": "sp", "dstPort": "dp",
    "proto": "pr", "flags": "flg", "srcTos": "stos", "tos": "stos",
    "packets": "ipkt", "inPackets": "ipkt", "bytes": "ibyt", "inBytes": "ibyt",
    "input": "in", "output": "out", "srcAS": "sas", "dstAS": "das",
}


@lru_cache(maxsize=8)
def nfdump_version(binary):
    # Cache por binario: nao executar -V a cada regra/minuto.
    version = _run(["-V"], 5)
    m = re.search(r"Version:\s*(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        raise QueryError("não foi possível identificar a versão do nfdump")
    return tuple(map(int, m.groups()))


def _modern_csv(binary):
    return nfdump_version(binary) >= (1, 7, 5)


def record_output():
    return _RECORD_CSV if _modern_csv(NFDUMP) else "csv"


def _csv_blocks(text):
    """Separa a saida CSV do nfdump em (linhas_de_dados, resumo)."""
    data, summary = [], {}
    lines = [l for l in text.splitlines() if l.strip() and l.strip() != "No matching flows"]
    if "Summary" in lines:
        i = lines.index("Summary")
        if i + 2 < len(lines) + 1 and len(lines) > i + 2:
            keys, vals = lines[i + 1].split(","), lines[i + 2].split(",")
            summary = dict(zip(keys, vals))
        lines = lines[:i]
    if lines:
        data = list(csv.DictReader(io.StringIO("\n".join(lines))))
        if "firstSeen" in lines[0].split(","):
            data = [{_RECORD_ALIASES.get(k, k): v for k, v in row.items()} for row in data]
            # CSV gerado por -A srcip,dstip inclui firstSeen e duration,
            # mas nao lastSeen. Recuperar o fim sem inventar portas/ASNs.
            for row in data:
                if not row.get("te") and row.get("ts") and row.get("td"):
                    try:
                        end = datetime.fromisoformat(row["ts"]) + timedelta(seconds=float(row["td"]))
                        row["te"] = end.isoformat(sep=" ", timespec="milliseconds")
                    except (ValueError, TypeError, OverflowError) as exc:
                        raise QueryError("intervalo CSV de fluxo inválido") from exc
    return data, summary


def protocol_summary(text):
    """Total exato de uma consulta -s proto/bytes -n 0 (todos os protocolos).
    Nunca somar um top N de IPs: o total seria parcial ou duplicado.
    """
    rows, summary = _csv_blocks(text)
    if summary:
        return summary
    totals = {"flows": 0, "bytes": 0, "packets": 0}
    for row in rows:
        try:
            for key, column in (("flows", "fl"), ("bytes", "byt"), ("packets", "pkt")):
                value = int(row[column])
                if value < 0:
                    raise ValueError("contador negativo")
                totals[key] += value
        except (KeyError, TypeError, ValueError) as exc:
            raise QueryError("resumo CSV do nfdump inválido") from exc
    if not rows:
        header = text.strip().splitlines()
        if header and header[0].strip() != "No matching flows" and not {"fl", "byt", "pkt"}.issubset(header[0].split(",")):
            raise QueryError("formato de resumo CSV do nfdump desconhecido")
    # O CSV de estatisticas mostra ts/te com resolucao de segundos. A taxa
    # media segue a janela observada (aproximada), nao a soma de taxas por proto.
    try:
        duration = (max(datetime.fromisoformat(r["te"]) for r in rows) -
                    min(datetime.fromisoformat(r["ts"]) for r in rows)).total_seconds() if rows else 0
        duration = max(duration, max((_num(r, "td") for r in rows), default=0))
    except (KeyError, ValueError, TypeError) as exc:
        raise QueryError("intervalo do resumo CSV do nfdump inválido") from exc
    totals["avg_bps"] = int(totals["bytes"] * 8 / duration) if duration > 0 else 0
    totals["avg_pps"] = int(totals["packets"] / duration) if duration > 0 else 0
    totals["avg_bpp"] = totals["bytes"] // totals["packets"] if totals["packets"] else 0
    return {key: str(value) for key, value in totals.items()}


def total_summary(rng, expanded, timeout):
    return protocol_summary(_run(rng + ["-o", "csv", "-s", "proto/bytes", "-n", "0", expanded], timeout))


def _num(row, *keys):
    for k in keys:
        v = row.get(k)
        if v not in (None, ""):
            try:
                return float(v.strip())
            except ValueError:
                pass
    return 0.0


def run(expr, start, end, mode, order, limit, flow_dir, table, lock_path=None, budget=TIME_BUDGET):
    if mode not in MODES:
        raise QueryError("tipo de análise inválido")
    if order not in ORDERS:
        raise QueryError("ordenação inválida")
    limit = int(limit)
    if not 1 <= limit <= 500:
        raise QueryError("quantidade entre 1 e 500")
    if end <= start:
        raise QueryError("o fim do período deve ser depois do início")
    max_window = MAX_WINDOW_FLOWS if mode == "flows" else MAX_WINDOW
    if end - start > max_window:
        raise QueryError("período máximo: %d h para este tipo de análise" % (max_window.total_seconds() // 3600))
    expanded = expand(expr, table)
    if mode in ("srcnet24", "dstnet24"):
        expanded = "(" + expanded + ") and ipv4"
    if mode in ("srcgeo", "dstgeo") or re.search(r'\b(?:src|dst)\s+geo\b', expanded, re.I):
        geodb = os.environ.get("ORBYMON_NFDUMP_GEODB") or os.environ.get("NFGEODB")
        if not geodb or not Path(geodb).is_file() or not os.access(geodb, os.R_OK):
            raise QueryError("Filtro por país exige GeoDB do nfdump. Configure ORBYMON_NFDUMP_GEODB "
                             "com o arquivo gerado por geolookup; GeoLite2 MMDB isolado não basta.")
    flow_dir = Path(flow_dir)
    files = select_files(flow_dir, start, end)
    res = Result(mode, order, expr, expanded, start, end, len(files))
    if not files:
        res.notes.append("Nenhum arquivo de fluxo no período (retenção ou coletor parado).")
        return res
    lock = None
    if lock_path:
        lock = open(lock_path, "a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            raise QueryError("outra análise está em andamento; tente em alguns segundos")
    t0 = time.monotonic()
    try:
        rng = ["-R", "%s/%s:%s" % (flow_dir, files[0], files[-1])]
        left = lambda: budget - (time.monotonic() - t0)
        if mode == "tcpflags":
            # Categorias sobrepostas: o mesmo fluxo pode apresentar múltiplas
            # flags, portanto não se pode somar grupos como total exclusivo.
            base = "(" + expanded + ") and proto tcp"
            categories = (("SYN sem ACK", "flags S and not flags A"),
                          ("SYN + ACK", "flags SA"),
                          ("RST", "flags R"), ("FIN", "flags F"), ("ACK", "flags A"))
            res.columns = ["Flags TCP observadas", "Fluxos", "Pacotes", "Bytes", "pps", "bps"]
            for label, clause in categories:
                if left() < 3:
                    res.notes.append("Ranking de flags parcial: orçamento de consulta atingido.")
                    break
                totals = total_summary(rng, base + " and " + clause, left())
                res.rows.append({"Flags TCP observadas": label,
                                 "Fluxos": _num(totals, "flows"),
                                 "Pacotes": _num(totals, "packets"),
                                 "Bytes": _num(totals, "bytes"),
                                 "pps": _num(totals, "avg_pps"),
                                 "bps": _num(totals, "avg_bps")})
            res.rows.sort(key=lambda x: x.get({"bytes":"Bytes","packets":"Pacotes",
                                               "flows":"Fluxos","pps":"pps","bps":"bps",
                                               "bpp":"Bytes"}.get(order,"Bytes"),0),reverse=True)
            res.rows = res.rows[:limit]
            res.notes.append("Flags TCP sobrepostas: categorias não mutuamente exclusivas; "
                             "não some os valores para obter o total.")
        elif mode in ("srcnet24", "dstnet24"):
            side = "src" if mode == "srcnet24" else "dst"
            out = _run(rng + ["-A", side + "ip4/24", "-o", "csv",
                              "-s", "record/%s" % order, "-n", str(limit), expanded], left())
            rows, res.summary = _csv_blocks(out)
            label = MODES[mode][0]
            res.columns = [label, "Fluxos", "Pacotes", "Bytes", "bytes/pacote"]
            col = "sa" if side == "src" else "da"
            for r in rows[:limit]:
                ip = (r.get(col) or "").strip()
                try:
                    net = str(ip_network(ip + "/24", strict=False))
                except ValueError as exc:
                    raise QueryError("nfdump retornou IPv4 inválido para agregação /24") from exc
                pk = _num(r, "ipkt", "pkt")
                byt = _num(r, "ibyt", "byt")
                res.rows.append({label: net, "Fluxos": _num(r, "fl"),
                                 "Pacotes": pk, "Bytes": byt,
                                 "bytes/pacote": byt / pk if pk else 0})
            res.notes.append("Ranking de /24 apenas IPv4; não inclui IPv6.")
        elif mode in ("flows", "record", "pair"):
            # top N por -s record (com -A no modo pares). Nao usar -c: no nfdump ele limita os fluxos LIDOS,
            # nao os mostrados (o resultado seria "os primeiros N", nao "os maiores N").
            agg = ["-A", "srcip,dstip"] if mode == "pair" else []
            # -A exige o literal "csv" no nfdump 1.7.5: o proprio leitor
            # gera o formato com os campos da chave de agregacao.
            output = "csv" if mode == "pair" else record_output()
            out = _run(rng + agg + ["-o", output, "-s", "record/%s" % order, "-n", str(limit), expanded], left())
            rows, res.summary = _csv_blocks(out)
            if mode == "pair":
                res.columns = ["Origem", "Destino", "Pacotes", "Bytes", "bytes/pacote", "Início", "Fim"]
            else:
                res.columns = ["Início", "Duração (s)", "Origem", "Porta orig.", "Destino", "Porta dest.", "Proto",
                               "Flags", "ToS", "Pacotes", "Bytes", "bytes/pacote", "Entrada", "Saída", "AS orig.",
                               "AS dest."]
            for r in rows[:limit]:
                pk, by = _num(r, "ipkt"), _num(r, "ibyt")
                row = {"Início": r.get("ts", "").split(".")[0], "Fim": r.get("te", "").split(".")[0],
                       "Duração (s)": _num(r, "td"), "Origem": r.get("sa", ""), "Porta orig.": r.get("sp", ""),
                       "Destino": r.get("da", ""), "Porta dest.": r.get("dp", ""), "Proto": proto_name(r.get("pr", "")),
                       "Flags": r.get("flg", "").replace(".", ""), "ToS": r.get("stos", ""), "Pacotes": pk,
                       "Bytes": by, "bytes/pacote": round(by / pk) if pk else 0, "Entrada": r.get("in", ""),
                       "Saída": r.get("out", ""), "AS orig.": r.get("sas", ""), "AS dest.": r.get("das", "")}
                res.rows.append({k: row[k] for k in res.columns} | {"_ts": row["Início"]})
        else:
            stat = MODES[mode][1]
            out = _run(rng + ["-o", "csv", "-s", "%s/%s" % (stat, order), "-n", str(limit), expanded], left())
            rows, res.summary = _csv_blocks(out)
            res.columns = [MODES[mode][0], "Fluxos", "% fluxos", "Pacotes", "% pacotes", "Bytes", "% bytes",
                           "pps", "bps", "bytes/pacote"]
            for r in rows[:limit]:
                res.rows.append({MODES[mode][0]: r.get("val", "").strip(), "Fluxos": _num(r, "fl"),
                                 "% fluxos": _num(r, "flP"), "Pacotes": _num(r, "pkt", "ipkt"),
                                 "% pacotes": _num(r, "pktP", "ipktP"), "Bytes": _num(r, "byt", "ibyt"),
                                 "% bytes": _num(r, "bytP", "ibytP"), "pps": _num(r, "pps", "ipps"),
                                 "bps": _num(r, "bps", "ibps"), "bytes/pacote": _num(r, "bpp", "ibpp")})
        if not res.summary:
            res.summary = total_summary(rng, expanded, left())
        # serie temporal: total do filtro em ate SERIES_POINTS fatias
        for part in chunks(files, SERIES_POINTS):
            if left() < 3:
                res.notes.append("Gráfico parcial: tempo limite atingido.")
                break
            out = _run(["-R", "%s/%s:%s" % (flow_dir, part[0], part[-1]), "-o", "csv", "-s", "proto/bytes",
                        "-n", "0", expanded], left())
            summ = protocol_summary(out)
            p0 = (flow_dir / part[0]).stat().st_mtime - 30
            p1 = (flow_dir / part[-1]).stat().st_mtime
            secs = max(30.0, p1 - p0)
            res.series.append({"start": datetime.fromtimestamp(p0, timezone.utc).replace(tzinfo=None),
                               "end": datetime.fromtimestamp(p1, timezone.utc).replace(tzinfo=None),
                               "t": datetime.fromtimestamp(p1, timezone.utc).replace(tzinfo=None),
                               "bps": _num(summ, "bytes") * 8 / secs, "pps": _num(summ, "packets") / secs,
                               "flows": _num(summ, "flows")})
    finally:
        if lock:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
    res.elapsed = time.monotonic() - t0
    return res


def rank_countries_maxmind(res, enricher, mode, limit, order):
    """Agrupa por país o top 500 IPs de uma consulta de IPs.

    A consulta nfdump original já foi executada com modo srcip/dstip e -n 500.
    País MMDB não é filtro global de fluxo: o ranking é PARCIAL por construção.
    O resumo do filtro, quando existente, continua descrevendo TODOS os fluxos.
    """
    if mode not in ("srcgeo", "dstgeo"):
        raise QueryError("modo de país inválido")
    if enricher is None or getattr(enricher, "city_reader", None) is None:
        raise QueryError("Ranking por país exige a base MaxMind GeoLite2-City.mmdb "
                         "legível pelo painel Admin.")
    original = "IP de origem" if mode == "srcgeo" else "IP de destino"
    label = "País de origem (MaxMind)" if mode == "srcgeo" else "País de destino (MaxMind)"
    group = {}
    for row in res.rows:
        ip = row.get(original, "").strip()
        if not ip:
            continue
        country = (enricher.lookup(ip) or {}).get("country") or "Sem identificação"
        item = group.setdefault(country, {"Fluxos": 0.0, "Pacotes": 0.0,
                                          "Bytes": 0.0, "pps": 0.0, "bps": 0.0})
        for key in item:
            item[key] += float(row.get(key) or 0)
    rows = [{label: country, **values} for country, values in group.items()]
    sorter = {"bytes":"Bytes","packets":"Pacotes","flows":"Fluxos",
              "pps":"pps","bps":"bps","bpp":"Bytes"}.get(order,"Bytes")
    rows.sort(key=lambda x: x[sorter], reverse=True)
    res.columns = [label, "Fluxos", "Pacotes", "Bytes", "pps", "bps"]
    res.rows = rows[:limit]
    res.mode = mode
    res.notes.append(
        "Ranking por país com MaxMind GeoLite2: distribuição PARCIAL dos até 500 "
        "IPs mais relevantes da consulta. Os indicadores gerais e o gráfico "
        "representam o filtro total, não apenas esses países. País do bloco IP "
        "não comprova localização física nem autoria do tráfego."
    )
    return res


# ------------------------------------------------------------------ apresentacao
def annotate(res, scopes=None, ifnames=None, geo=None, nat=None):
    """Acrescenta rotulos as linhas: tipo do IP (nosso), nome da interface, servico da porta, ASN/pais do IP
    remoto (geo: enrichment.Enricher) e o assinante por tras do IP:porta do pool CGNAT (nat: funcao
    lookup_many([ip, porta, proto, epoch]) -> [[ip_privado, porta] | None])."""
    ifnames = ifnames or {}
    ip_cols = ("Origem", "Destino", "IP de destino", "IP de origem", "IP (origem ou destino)")
    pending = []
    for row in res.rows:
        tags = {}
        for col, val in row.items():
            if not isinstance(val, str) or not val or col.startswith("_"):
                continue
            if col in ("Entrada", "Saída", "Interface de entrada", "Interface de saída") and val.isdigit():
                name = ifnames.get(int(val))
                if name:
                    tags[col] = name
            elif col.startswith("Porta") and val.isdigit():
                svc = SERVICES.get(int(val))
                if svc:
                    tags[col] = svc
            elif col in ip_cols:
                try:
                    ip_address(val)
                except ValueError:
                    continue
                scope, pool = (scopes.classify(val)[:2]) if scopes is not None else ("", "")
                label = {"cgnat_pool": "pool " + pool, "dedicated": "dedicado", "cgnat_private": "assinante",
                         "infra": "infra"}.get(scope)
                if scope == "dedicated" and scopes is not None and hasattr(scopes, "classification_origin"):
                    origin = scopes.classification_origin(val)
                    if origin == "protected_fallback":
                        label = "rede protegida · papel não confirmado"
                    elif origin == "explicit_dedicated":
                        label = "dedicado (cadastrado)"
                    elif origin == "ipv6_protected":
                        label = "IPv6 protegido (vínculo não confirmado)"
                if label:
                    tags[col] = label
                    port_col = {"Origem": "Porta orig.", "Destino": "Porta dest."}.get(col)
                    if scope == "cgnat_pool" and nat and port_col and str(row.get(port_col, "")).isdigit() \
                            and row.get("_ts"):
                        pending.append((row, col, val, int(row[port_col]), row.get("Proto", ""), row["_ts"]))
                elif geo is not None:
                    info = geo.lookup(val) or {}
                    parts = []
                    if info.get("asn"):
                        parts.append(("AS%d %s" % (info["asn"], info.get("asn_name", ""))).strip()[:40])
                    if info.get("country"):
                        parts.append(info["country"])
                    if parts:
                        tags[col] = " · ".join(parts)
        row["_tags"] = tags
    if pending:
        keys = []
        for _, _, ip, port, proto, ts in pending:
            try:
                epoch = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                epoch = 0
            keys.append([ip, port, proto, epoch])
        try:
            found = nat(keys)
        except Exception:
            found = None
            res.notes.append("Assinante do CGNAT indisponível (receptor NAT do A10 não respondeu).")
        failed = False
        for (row, col, *_), hit in zip(pending, found or []):
            if isinstance(hit, (list, tuple)) and hit:
                row["_tags"][col] = row["_tags"].get(col, "") + " → assinante " + str(hit[0])
            elif hit:                  # LookupFailure: falha de consulta, nao "sem assinante"
                failed = True
        if failed:
            res.notes.append("Assinante do CGNAT parcial: parte da consulta ao receptor NAT do A10 falhou.")
    return res


def svg_series(series, key="bps", width=900, height=180, marks=None, links=None):
    """Linha SVG com faixas clicáveis opcionais, sem JavaScript.

    Links de navegação devem ser gerados no servidor, por URL HTTPS/relativa
    já validada. O destino GET apenas preenche a análise, sem executar nfdump.
    """
    pts = [s[key] for s in series]
    if len(pts) < 2:
        return ""
    top = max(pts) or 1.0
    step = width / (len(pts) - 1)
    coords = " ".join("%.1f,%.1f" % (i * step, height - 10 - (v / top) * (height - 30)) for i, v in enumerate(pts))
    area = "0,%d %s %.1f,%d" % (height - 10, coords, (len(pts) - 1) * step, height - 10)
    label = human(top, {"bps": "bps", "pps": "pps", "flows": "fluxos/min", "bpp": "B/pacote"}.get(key, key))
    first, last = series[0]["t"].strftime("%H:%M"), series[-1]["t"].strftime("%H:%M")
    dots = "".join('<rect x="%.1f" y="0" width="%.1f" height="%d" class="hit"/>' %
                   (i * step - step / 2, step, height - 10)
                   for i, m in enumerate(marks or []) if m)
    click_areas = ""
    if links and len(links) == len(pts):
        for i, href in enumerate(links):
            if not href:
                continue
            click_areas += (
                '<a href="%s" aria-label="Preparar investigação da fatia UTC">'
                '<rect x="%.1f" y="0" width="%.1f" height="%d" fill="transparent" '
                'pointer-events="all"><title>Selecionar esta fatia de tempo</title></rect></a>'
            ) % (html_escape(href, quote=True), max(0.0, i * step - step / 2),
                 step if i else step / 2, height - 10)
    return ('<svg class="chart" viewBox="0 0 %d %d" role="img" aria-label="Tráfego do filtro no período">' +
            dots + '<polygon points="%s" class="area"/><polyline points="%s" class="line"/>'
            '<text x="4" y="14" class="lbl">pico %s</text>'
            '<text x="4" y="%d" class="lbl">%s UTC</text>'
            '<text x="%d" y="%d" class="lbl" text-anchor="end">%s UTC</text>'
            ) % (width, height, area, coords, label, height - 1, first, width - 4, height - 1, last) + click_areas + '</svg>'


def human(v, unit):
    v = float(v or 0)
    for factor, prefix in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        if abs(v) >= factor:
            return "%.2f %s%s" % (v / factor, prefix, unit)
    return "%.0f %s" % (v, unit)
