"""Reprodução passiva do filtro Huawei 39. Executar como orbymon, sem acesso SQL."""

import csv
import hmac
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

RULE = "@src_rede and proto tcp and dst port in [23 2323] and flags S and not flags A"
REVERSE = "@dst_rede and proto tcp and src port in [23 2323] and flags A"
MIN = timedelta(minutes=1)
READERS = ("/usr/local/bin/nfdump", "/opt/nfdump-1.8.1/bin/nfdump")
FOLDER = Path("/var/lib/orbymon/flows/huawei")
FORMAT = "csv:%te,%sa,%da,%sp,%dp,%ipkt"
HEADER = ["lastSeen", "srcAddr", "dstAddr", "srcPort", "dstPort", "inPackets"]
LIMIT = 200 * 60
PORTS = {23, 2323}


class Gap(Exception):
    pass


def decode(text, reverse=False):
    rows = csv.reader(io.StringIO(text), strict=True)
    if next(rows, None) != HEADER:
        raise Gap("formato")
    counts = Counter()
    for record in rows:
        if not record:
            continue
        if record == ["No matching flows"] and not counts:
            if any(rows):
                raise Gap("formato")
            return counts
        te, sa, da, sp, dp, packets = record
        stamp = datetime.strptime(te, "%Y-%m-%d %H:%M:%S.%f").replace(
            tzinfo=timezone.utc
        )
        sp, dp, packets = int(sp), int(dp), int(packets)
        if not (
            0 <= sp <= 65535
            and 0 <= dp <= 65535
            and packets >= 0
            and (sp if reverse else dp) in PORTS
        ):
            raise Gap("registro")
        counts[
            (
                str(ip_address(sa)),
                str(ip_address(da)),
                sp,
                dp,
                stamp.timestamp(),
                packets,
            )
        ] += 1
    if not counts:
        raise Gap("formato")
    return counts


def read(binary, filename, expression, reverse=False):
    cmd = [binary, "-r", str(filename), "-o", FORMAT, expression]
    result = subprocess.run(
        cmd,
        check=False,
        timeout=10,
        capture_output=True,
        text=True,
        env={"TZ": "UTC", "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    if result.returncode or result.stderr.strip():
        raise Gap("nfdump")
    return decode(result.stdout, reverse)


def identity(files):
    if len(files) != 2 or len(set(files)) != 2:
        raise Gap("cobertura")
    out = []
    for file in files:
        if file.is_symlink() or not file.is_file():
            raise Gap("arquivo")
        s = file.stat()
        out.append((s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns))
    return out


def minute(files, expression, reverse=False):
    before = identity(files)
    result = Counter()
    for path in files:
        first = read(READERS[0], path, expression, reverse)
        second = read(READERS[1], path, expression, reverse)
        if first != second:
            raise Gap("leitores")
        result.update(first)
    if before != identity(files):
        raise Gap("rotacao")
    return result


def above(rows):
    summary = Counter()
    for (src, _, _, _, _, packets), n in rows.items():
        summary[src] += n * packets
    return {src: p for src, p in summary.items() if p > LIMIT}


def compare(window, previous=None):
    """Um disparo antigo pode ter líderes diferentes. O novo exige interseção."""
    if len(window) != 3:
        raise Gap("cobertura")
    ranks = [above(rows) for rows in window]
    same = set.intersection(*(set(r) for r in ranks))
    opening = None if previous is None else same - set(above(previous))
    return ranks, same, opening


def correlate(rows, resolve):
    # Somente para pools. Comparar fim do fluxo e arredondamento do F4.
    keys = sorted({(s, sp, "tcp", t) for s, _, sp, _, t, _ in rows if sp})
    if not keys or resolve is None:
        return "indisponivel", 0, 0
    sample = keys[:128]
    paired = [k for item in sample for k in (item, (*item[:3], int(item[3] // 5) * 5))]
    try:
        answers = resolve(paired)
        if len(answers) != len(paired):
            return "incompleto", 0, 0
        matches = []
        for exact, rounded in zip(answers[::2], answers[1::2]):
            if exact is None and rounded is None:
                continue
            if not all(
                isinstance(v, (list, tuple))
                and len(v) == 2
                and isinstance(v[0], str)
                and type(v[1]) is int
                and 1 <= v[1] <= 65535
                for v in (exact, rounded)
            ):
                return "inconclusivo", 0, 0
            if tuple(exact) != tuple(rounded):
                return "divergente", 0, 0
            matches.append(ip_address(exact[0]))
    except (OSError, ValueError, TypeError, TimeoutError):
        return "falha", 0, 0
    state = "sem_mapa" if not matches else "parcial"
    if len(matches) == len(keys) and all(r[2] for r in rows):
        state = "concordante"
    return state, len(matches), len(set(matches))


def evidence(src, window, ranks, scopes, returns, resolve, key):
    selected = Counter()
    for rows in window:
        selected.update({r: n for r, n in rows.items() if r[0] == src})
    scope = scopes.classification_origin(src)
    nat, mapped, inside = ("nao_aplicavel", 0, 0)
    if scope == "cgnat_pool":
        nat, mapped, inside = correlate(selected, resolve)
    ports = Counter()
    external = set()
    replies = set()
    for (s, d, sp, dp, t, _), n in selected.items():
        ports[dp] += n
        if not scopes.is_local(d):
            external.add(d)
        if returns is not None and any(
            t <= u <= t + 180 for u in returns.get((d, s, dp, sp), ())
        ):
            replies.add(d)
    # Heurística de priorização do piloto. Não atribui dispositivo ou infecção.
    priority = (
        len(external) >= 20
        and scope == "explicit_dedicated"
        and all(
            len({r[1] for r in rows if r[0] == src and not scopes.is_local(r[1])}) >= 2
            for rows in window
        )
    )
    return {
        "alias": hmac.digest(key, src.encode(), "sha256").hex()[:20],
        "scope": scope,
        "level": "prioritario" if priority else "persistente",
        "pps": [round(rank[src] / 60, 2) for rank in ranks],
        "destinations": len({r[1] for r in selected}),
        "external": len(external),
        "port23": ports[23],
        "port2323": ports[2323],
        "returns": len(replies) if returns is not None else None,
        "nat": nat,
        "mapped": mapped,
        "inside": inside,
    }


def analyze(stamp, fetch, scopes, resolve, key):
    times = [stamp - i * MIN for i in (2, 1, 0)]
    window = [fetch(t, False) for t in times]
    try:
        previous = fetch(stamp - 3 * MIN, False)
    except Gap:
        previous = None
    ranks, same, opening = compare(window, previous)
    # O SOC marca só o terceiro minuto de cada sequência global.
    legacy = (
        0 if not all(ranks) else None if previous is None else int(not above(previous))
    )
    result = {
        "status": "ok",
        "legacy": legacy,
        "persistent": len(same),
        "opened": None if opening is None else len(opening),
        "peaks": [round(max(rank.values(), default=0) / 60, 2) for rank in ranks],
        "sources": [],
    }
    if not same:
        return result
    replies = {}
    try:
        for t in times:
            for s, d, sp, dp, when, _ in fetch(t, True):
                replies.setdefault((s, d, sp, dp), set()).add(when)
    except Gap:
        replies = None
    for src in sorted(same, key=lambda s: (-max(r[s] for r in ranks), s))[:20]:
        item = evidence(src, window, ranks, scopes, replies, resolve, key)
        item["new"] = None if opening is None else int(src in opening)
        result["sources"].append(item)
    return result


def reader_identity(path):
    st = os.stat(path)
    return (
        os.path.realpath(path),
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


def version(path):
    result = subprocess.run(
        [path, "-V"], capture_output=True, text=True, check=True, timeout=5
    )
    match = re.search(r"Version:\s*(\d+)\.(\d+)\.(\d+)", result.stdout + result.stderr)
    return tuple(map(int, match.groups())) if match else None


def main():
    if os.geteuid() == 0:
        raise SystemExit("Execute o worker sem privilégios")
    sys.path.insert(0, "/opt/orbymon/src")
    from fmn_filters import a10_nat, bidir_config
    from fmn_filters import filter_rules as filters

    if [version(p) for p in READERS] != [(1, 7, 11), (1, 8, 1)]:
        raise SystemExit("Versões incompatíveis")
    cfg = bidir_config.read_config("/etc/orbymon/bidir.json")
    if cfg["source"] != "huawei":
        raise SystemExit("Perfil incompatível")
    paths = (*READERS, "/etc/orbymon/bidir.json", cfg["cgnat_profile_path"])
    identities = [reader_identity(p) for p in paths]
    profile = bidir_config.load_profile(cfg)
    scopes = bidir_config.build_scopes(cfg, profile)
    table = filters.fq.macros(cfg, profile)
    queries = [
        filters.edge_filter(filters.fq.expand(expr, table), direction, cfg)
        for expr, direction in [(RULE, "out"), (REVERSE, "in")]
    ]
    request = json.load(sys.stdin)
    key = bytes.fromhex(request["key"])
    stamps = [datetime.fromisoformat(t) for t in request["times"]]
    files = filters.minute_files(
        FOLDER,
        min(stamps) - 3 * MIN,
        max(stamps) + MIN + timedelta(seconds=filters.SETTLE),
    )
    socket = Path(cfg["nat_socket"])

    def resolve(keys):
        return a10_nat.lookup_many(str(socket), keys, timeout=2, chunk=256, retries=0)

    nat = resolve if socket.is_socket() and not socket.is_symlink() else None
    cache = {}

    def fetch(t, reverse):
        k = (t, reverse)
        if k not in cache:
            try:
                cache[k] = minute(
                    [FOLDER / name for name in files.get(t, [])],
                    queries[reverse],
                    reverse,
                )
            except Gap as exc:
                cache[k] = exc
            except (OSError, ValueError, csv.Error, subprocess.TimeoutExpired):
                cache[k] = Gap("leitura")
        if isinstance(cache[k], Gap):
            raise cache[k]
        return cache[k]

    for stamp in sorted(stamps):
        try:
            result = analyze(stamp, fetch, scopes, nat, key)
        except Gap as exc:
            result = {"status": str(exc)}
        print(json.dumps(dict(stamp=str(stamp), **result)), flush=True)
        cache = {k: v for k, v in cache.items() if k[0] >= stamp - 2 * MIN}
    if identities != [reader_identity(p) for p in paths]:
        raise SystemExit("Perfil alterado durante a coleta")


if __name__ == "__main__":
    main()
