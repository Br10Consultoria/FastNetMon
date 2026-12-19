"""Correlacao passiva e limitada de C2/reputacao com NETMAP gerenciado.

Somente fluxos Huawei post-NAT com porta publica de origem observada.
Atribuicao = candidato deterministico da versao NETMAP vigente, nao prova de
assinatura/contrato. Nao acessa roteadores, nao altera regras e nao deduz portas
privadas. Eventos sem evidencia suficiente nunca recebem IP privado.
"""
from bisect import bisect_right
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import time

from . import cgnat_outbound as cg
from .cgnat_live import extract
from .ingest_nfcapd import ROOT, decode_file
from .netmap_lookup import decode_snapshot, lookup

MAX_FILES = 80
MAX_EVIDENCE = 3000
MAX_SECONDS = 180
LOOKAHEAD_MINUTES = 2
RETENTION_DAYS = 30
TABLE = "orbymon_private.orby_threat_netmap_evidence"

INSERT = """INSERT IGNORE INTO """ + TABLE + """ (
 event_id,private_ip,public_ip,public_port,remote_ip,remote_port,protocol,
 category,sources,malware,if_index,first_seen,last_seen,bytes_est,packets_est,
 mapping_effective_utc)
 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""


def load_versions(db, until):
    """Historico efetivo UTC, com intervalo encerrado na proxima ativacao."""
    with db.cursor() as cur:
        cur.execute(
            "SELECT effective_utc,body FROM orbymon_private.orby_netmap_versions "
            "WHERE effective_utc < %s ORDER BY effective_utc DESC LIMIT 256",
            (until,))
        rows = list(reversed(cur.fetchall()))
    starts, snapshots = [], []
    for n, (effective, body) in enumerate(rows):
        effective = effective.replace(tzinfo=timezone.utc) if effective.tzinfo is None else effective.astimezone(timezone.utc)
        first, last, rules = decode_snapshot(json.loads(body))
        first = max(first, effective)
        if n + 1 < len(rows):
            nxt = rows[n + 1][0]
            nxt = nxt.replace(tzinfo=timezone.utc) if nxt.tzinfo is None else nxt.astimezone(timezone.utc)
            last = min(last, nxt)
        starts.append(effective)
        snapshots.append((first, last, rules))
    return starts, snapshots


def correlate_event(event, idx, pools, versions, face_index, remote_filter=None):
    """Devolve apenas atribuicao candidata univoca, sem inferir porta privada."""
    row, sport, first, last = event[:4]
    _, public, remote, proto, dport, _, _, nbytes, packets, _ = row
    if (remote_filter is not None and remote not in remote_filter) or sport is None or proto not in ("tcp", "udp"):
        return None
    # Faça a triagem do destino antes do lookup de cada regra NETMAP.
    # IOCs IP:porta exigem porta de destino coincidente.
    infos = {item for item in idx.lookup(remote) if item[2] in (0, dport)}
    if not infos:
        return None
    public_addr = ip_address(public)
    if public_addr.version != 4 or not any(public_addr in n for n in pools):
        return None
    starts, snapshots = versions
    start_at = datetime.fromtimestamp(first, timezone.utc)
    end_at = datetime.fromtimestamp(last, timezone.utc)
    pos = bisect_right(starts, start_at) - 1
    if pos < 0 or pos != bisect_right(starts, end_at) - 1:
        return None
    snapshot = snapshots[pos]
    if not snapshot[0] <= start_at <= end_at < snapshot[1]:
        return None
    mapping = lookup(snapshot, public, sport, proto, start_at.isoformat())
    if mapping["state"] != "candidate" or len(mapping["candidates"]) != 1:
        return None
    from .threat_intel import classify
    category, sources, _, malware = classify(infos)
    private = mapping["candidates"][0]
    identifier = "|".join(str(v) for v in
        (public, sport, remote, dport, proto, face_index, repr(first), repr(last)))
    return (sha256(identifier.encode("utf-8")).hexdigest(), private, public, sport,
            remote, dport, proto, category, sources, malware, face_index,
            start_at.replace(tzinfo=None), end_at.replace(tzinfo=None),
            float(nbytes), float(packets), snapshot[0].replace(tzinfo=None))


def run(db, idx, begin, end, *, config_path=cg.CONFIG,
        folder=None, now=None, decoder=decode_file):
    """Examina diretamente fluxos Huawei; independe de novos hits no rollup F4.

    Revarre pequena sobreposicao de janelas com INSERT IGNORE idempotente.
    Nunca preenche fatos anteriores a vigencia do NETMAP.
    """
    if end <= begin:
        return dict(stored=0, files=0, missing=0, skipped="empty_window")
    if end - begin > timedelta(minutes=40):
        begin = end - timedelta(minutes=40)
    try:
        cfg = cg.load(config_path)
    except FileNotFoundError:
        # Instalacoes sem CGNAT/NETMAP sao suportadas. Nao confundir modulo
        # opcional ausente com falha de coleta C2; outros erros propagam.
        return dict(stored=0, files=0, missing=0, skipped="cgnat_outbound_not_configured")
    faces = [f for f in cfg["interfaces"] if f["role"] == "post_nat"]
    if not faces:
        return dict(stored=0, files=0, missing=0, skipped="no_post_nat_face")
    from .bidir_config import read_config, load_profile
    bidir = read_config("/etc/orbymon/bidir.json")
    pools = [ip_network(x) for x in cg.effective_pools(cfg, load_profile(bidir))]
    versions = load_versions(db, end)
    if not versions[0]:
        return dict(stored=0, files=0, missing=0, skipped="no_managed_netmap")
    folder = Path(folder) if folder is not None else ROOT / "huawei"
    now = time.time() if now is None else now
    names = cg.expected_names(begin, end + timedelta(minutes=LOOKAHEAD_MINUTES), cfg["zone"])
    truncated = len(names) > MAX_FILES
    names = names[-MAX_FILES:]
    files = missing = errors = stored = bad_records = 0
    seen = set()
    started = time.monotonic()
    for name in names:
        if time.monotonic() - started > MAX_SECONDS:
            truncated = True
            break
        path = folder / name
        try:
            st = path.stat()
            if path.is_symlink() or not path.is_file() or st.st_size <= 0 or now - st.st_mtime < 45:
                missing += 1
                continue
            _, records, _ = decoder(path, now, max_flow_age_hours=52)
        except Exception:
            # nfdump/decode incompleto nunca deve impedir a deteccao C2 legada.
            errors += 1
            continue
        files += 1
        for raw in records:
            for face in faces:
                try:
                    event = extract(raw, begin, end, face)
                    if event is None:
                        continue
                    evidence = correlate_event(event, idx, pools, versions, face["index"])
                except (ValueError, KeyError, TypeError):
                    bad_records += 1
                    continue
                if evidence is None or evidence[0] in seen:
                    continue
                seen.add(evidence[0])
                with db.cursor() as cur:
                    cur.execute(INSERT, evidence)
                    stored += int(cur.rowcount > 0)
                if len(seen) >= MAX_EVIDENCE:
                    truncated = True
                    break
            if truncated and len(seen) >= MAX_EVIDENCE:
                break
        if truncated and len(seen) >= MAX_EVIDENCE:
            break
    with db.cursor() as cur:
        cur.execute("DELETE FROM " + TABLE + " WHERE last_seen < %s LIMIT 5000",
                    (end - timedelta(days=RETENTION_DAYS),))
    db.commit()
    return dict(stored=stored, files=files, missing=missing, errors=errors,
                bad_records=bad_records, capped=truncated, matched=len(seen))
