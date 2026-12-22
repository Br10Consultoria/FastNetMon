"""Registro operacional persistente de revisoes SOC.

Somente sincronizacao EXPLICITA e alteracao de estado por operador.
Nenhum import, escrita ou agendamento de Telegram, F4 ou mitigacao.
Identidade representa IP observado e servico; nunca identifica assinante NAT.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime

from .soc_notification_preview import _strong

TRACKED = frozenset((
    "REVISAO_MANUAL_PRIORITARIA", "REVISAO_MANUAL_REPETIDA",
    "NOVO_NA_SIMULACAO", "REPETIDO_NA_SIMULACAO",
))
STATES = frozenset(("new", "in_review", "closed"))
HEX64 = re.compile(r"^[0-9a-f]{64}$")
CASE_COLUMNS = (
    "case_id", "ip", "direction", "protocol", "port", "network", "kind",
    "state", "first_seen_utc", "last_seen_utc", "observation_count",
    "last_preview_status", "last_peers", "last_records", "last_qualified_hours",
    "review_note", "reviewed_by", "reviewed_at_utc", "closed_at_utc",
)


def case_identity(item):
    """Hash estavel de uma identidade observada; nao e ID de assinante."""
    if not isinstance(item, dict):
        raise ValueError("Candidato invalido")
    proto = str(item.get("protocol", "")).lower()
    direction = str(item.get("direction", ""))
    kind = str(item.get("kind", ""))
    network = item.get("network")
    ip = str(ipaddress.ip_address(item.get("ip", "")))
    port = item.get("port")
    if (proto not in ("tcp", "udp") or direction != "in"
            or kind != "distributed" or not isinstance(network, str)
            or not 0 < len(network) <= 160 or not isinstance(port, int)
            or isinstance(port, bool) or not 1 <= port <= 65535):
        raise ValueError("Identidade SOC nao elegivel")
    source = json.dumps(
        [direction, network, ip, proto, port, kind],
        separators=(",", ":"), ensure_ascii=False,
    )
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _tracked(item):
    if item.get("status") not in TRACKED:
        return False
    if not _strong(item):
        return False
    try:
        case_identity(item)
        for name in ("peers", "slices", "records", "qualified_hours"):
            n = item[name]
            if not isinstance(n, int) or isinstance(n, bool) or n < 0:
                return False
    except (ValueError, TypeError, KeyError):
        return False
    return True


def sync(db, bucket_end, proposals):
    """Grava exatamente uma observacao por caso/janela, transacionalmente.

    Nao liga timers nem envia mensagens. Reexecutar a MESMA janela e idempotente.
    Estado manual (in_review/closed) nunca e sobrescrito automaticamente.
    """
    if not isinstance(bucket_end, datetime) or bucket_end.tzinfo is not None:
        raise ValueError("Fim da janela deve ser datetime UTC sem timezone")
    if not isinstance(proposals, (list, tuple)) or len(proposals) > 100:
        raise ValueError("Quantidade de candidatos invalida")
    stored, inserted, created, skipped = 0, 0, 0, 0
    db.begin()
    try:
        with db.cursor() as cur:
            for item in proposals:
                if not _tracked(item):
                    skipped += 1
                    continue
                case_id = case_identity(item)
                cur.execute(
                    "INSERT IGNORE INTO orby_soc_cases("
                    "case_id,ip,direction,protocol,port,network,kind,state,"
                    "first_seen_utc,last_seen_utc,observation_count,last_preview_status,"
                    "last_peers,last_records,last_qualified_hours) "
                    "VALUES(%s,%s,%s,%s,%s,%s,%s,'new',%s,%s,0,%s,%s,%s,%s)",
                    (case_id, item["ip"], item["direction"], item["protocol"],
                     item["port"], item["network"], item["kind"],
                     bucket_end, bucket_end, item["status"],
                     item["peers"], item["records"], item["qualified_hours"]),
                )
                created += int(cur.rowcount == 1)
                cur.execute(
                    "INSERT IGNORE INTO orby_soc_case_observations("
                    "case_id,bucket_end,preview_status,peers,slices,records,qualified_hours)"
                    " VALUES(%s,%s,%s,%s,%s,%s,%s)",
                    (case_id, bucket_end, item["status"], item["peers"],
                     item["slices"], item["records"], item["qualified_hours"]),
                )
                fresh = int(cur.rowcount == 1)
                inserted += fresh
                # Escrever ultimo resumo somente quando o timestamp e atual/mais novo.
                # Atualizar last_seen POR ULTIMO para nao confundir a comparacao.
                cur.execute(
                    "UPDATE orby_soc_cases SET "
                    "observation_count=observation_count+%s,"
                    "first_seen_utc=LEAST(first_seen_utc,%s),"
                    "last_preview_status=IF(last_seen_utc<=%s,%s,last_preview_status),"
                    "last_peers=IF(last_seen_utc<=%s,%s,last_peers),"
                    "last_records=IF(last_seen_utc<=%s,%s,last_records),"
                    "last_qualified_hours=IF(last_seen_utc<=%s,%s,last_qualified_hours),"
                    "last_seen_utc=GREATEST(last_seen_utc,%s) "
                    "WHERE case_id=%s",
                    (fresh, bucket_end, bucket_end, item["status"],
                     bucket_end, item["peers"], bucket_end, item["records"],
                     bucket_end, item["qualified_hours"], bucket_end, case_id),
                )
                stored += 1
        db.commit()
    except Exception:
        db.rollback()
        raise
    return dict(cases_seen=stored, cases_created=created,
                observations_added=inserted, skipped=skipped,
                alerts_sent=0)


def list_cases(cur, limit=100):
    if not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("Limite de casos invalido")
    cur.execute(
        "SET STATEMENT max_statement_time=3 FOR SELECT "
        + ",".join(CASE_COLUMNS) + " FROM orby_soc_cases "
        "ORDER BY last_seen_utc DESC LIMIT %s", (limit,),
    )
    return [
        dict(zip(CASE_COLUMNS, row), reappeared=bool(
            row[7] == "closed" and row[18] is not None and row[9] > row[18]
        ))
        for row in cur.fetchall()
    ]


def list_decisions(cur, limit=30):
    if not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("Limite de decisoes invalido")
    cur.execute(
        "SET STATEMENT max_statement_time=3 FOR "
        "SELECT case_id,old_state,new_state,actor,note,decided_at_utc "
        "FROM orby_soc_case_decisions ORDER BY id DESC LIMIT %s", (limit,),
    )
    cols = ("case_id", "old_state", "new_state", "actor", "note", "decided_at_utc")
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def set_state(db, case_id, state, note, actor):
    """Atualizacao manual auditavel; fecha sem reabrir por novo NetStream."""
    if not isinstance(case_id, str) or not HEX64.fullmatch(case_id):
        raise ValueError("Identificador de caso invalido")
    if state not in STATES:
        raise ValueError("Estado de caso invalido")
    if not isinstance(note, str) or len(note) > 500:
        raise ValueError("Nota deve ter ate 500 caracteres")
    if not isinstance(actor, str) or not re.fullmatch(r"[a-z0-9_.-]{3,40}", actor):
        raise ValueError("Operador invalido")
    if state == "closed" and not note.strip():
        raise ValueError("Informe justificativa para encerrar o caso")
    db.begin()
    try:
        with db.cursor() as cur:
            cur.execute(
                "SELECT state,review_note FROM orby_soc_cases "
                "WHERE case_id=%s FOR UPDATE", (case_id,),
            )
            old = cur.fetchone()
            if old is None:
                raise ValueError("Caso nao encontrado")
            old_state, old_note = old
            if old_state == state and old_note == note:
                db.commit()
                return False
            cur.execute(
                "UPDATE orby_soc_cases SET state=%s,review_note=%s,reviewed_by=%s,"
                "reviewed_at_utc=UTC_TIMESTAMP(),"
                "closed_at_utc=IF(%s='closed',UTC_TIMESTAMP(),NULL) "
                "WHERE case_id=%s",
                (state, note, actor, state, case_id),
            )
            cur.execute(
                "INSERT INTO orby_soc_case_decisions("
                "case_id,old_state,new_state,actor,note,decided_at_utc)"
                " VALUES(%s,%s,%s,%s,%s,UTC_TIMESTAMP())",
                (case_id, old_state, state, actor, note),
            )
        db.commit()
        return True
    except Exception:
        db.rollback()
        raise
