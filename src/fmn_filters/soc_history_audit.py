"""Diagnostico SOMENTE LEITURA de lacunas na consolidacao 6h/24h.

Distingue timer sem execucao, janela warming, snapshot ausente e
correlacao recuperavel. Nunca executa backfill automaticamente.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta

from . import behavior_history as history
from .soc_notification_preview import _select
from .soc_outbound_calibration import _parse_end

MAX_HOURS = 48
MAX_RECHECK = 8


def audit(cur, end=None, hours=24):
    if type(hours) is not int or not 1 <= hours <= MAX_HOURS:
        raise ValueError("Periodo entre 1 e 48 horas")
    if end is None:
        rows = _select(cur, "SELECT MAX(bucket_end) FROM orby_behavior_snapshots")
        if not rows or not rows[0][0]:
            raise RuntimeError("Sem snapshots horarios")
        end = rows[0][0]
    if not isinstance(end, datetime) or end.tzinfo is not None or any(
            (end.minute, end.second, end.microsecond)):
        raise ValueError("Fim UTC deve ser hora cheia")
    start = end - timedelta(hours=hours)
    expected = [start + timedelta(hours=i) for i in range(1, hours + 1)]
    windows = _select(cur,
        "SELECT bucket_end,horizon,state,available,reason "
        "FROM orby_behavior_long_windows WHERE bucket_end>%s "
        "AND bucket_end<=%s AND horizon IN (6,24) "
        "ORDER BY bucket_end,horizon LIMIT %s",
        (start, end, hours*2 + 1))
    if len(windows) > hours*2:
        raise RuntimeError("Mais janelas que o previsto")
    by = {}
    for at, horizon, state, available, reason in windows:
        key = (at, int(horizon))
        if at not in expected or key in by:
            raise RuntimeError("Historico duplicado ou malformado")
        by[key] = (str(state), int(available), str(reason or ""))
    slots = _select(cur,
        "SELECT bucket_end,policy_hash,row_count,chunk_count "
        "FROM orby_behavior_snapshots WHERE bucket_end>%s AND bucket_end<=%s "
        "ORDER BY bucket_end LIMIT %s",
        (start - timedelta(hours=24), end, MAX_HOURS+24+1))
    if len(slots) > MAX_HOURS+24:
        raise RuntimeError("Muitos snapshots; consulta interrompida")
    snap = {}
    for at, ph, n, chunks in slots:
        if at in snap:
            raise RuntimeError("Snapshot duplicado")
        snap[at] = (str(ph), int(n), int(chunks))

    details = []
    pending = []
    for at in expected:
        state6, have6, reason6 = by.get((at, 6), ("missing", 0, ""))
        state24, have24, reason24 = by.get((at, 24), ("missing", 0, ""))
        six_hours = [at-timedelta(hours=i) for i in range(5, -1, -1)]
        has_six = all(t in snap for t in six_hours)
        same_policy = has_six and len({snap[t][0] for t in six_hours}) == 1
        if state6 == "complete" and have6 == 6:
            recover = "not_needed"
        elif not has_six:
            recover = "snapshots_missing_or_expired"
        elif not same_policy:
            recover = "policy_changed"
        elif len(pending) >= MAX_RECHECK:
            recover = "not_checked_limit"
        else:
            pending.append(at)
            recover = "check"
        if state6 != "complete" or have6 != 6 or state24 != "complete" or have24 != 24:
            details.append({
                "bucket_end": at, "state_6h": state6, "available_6h": have6,
                "reason_6h": reason6, "state_24h": state24,
                "available_24h": have24, "reason_24h": reason24,
                "snapshot_meta_6h": sum(t in snap for t in six_hours),
                "repair_6h": recover,
            })
    for detail in details:
        if detail["repair_6h"] != "check":
            continue
        state, have, _rows, _thresholds, why = history.load(
            cur, detail["bucket_end"], 6)
        detail["repair_6h"] = ("dry_run_possible" if state == "complete" and
                                have == 6 else "not_recoverable_" + state)
        if why:
            detail["repair_reason"] = why

    missing6 = sum((at, 6) not in by for at in expected)
    incomplete6 = sum((at, 6) in by and by[(at,6)][:2] != ("complete",6)
                      for at in expected)
    complete6 = hours - missing6 - incomplete6
    return {
        "start_utc": start, "end_utc": end,
        "expected_6h": hours, "complete_6h": complete6,
        "missing_6h": missing6, "incomplete_6h": incomplete6,
        "possible_repair_6h": sum(d["repair_6h"] == "dry_run_possible"
                                  for d in details),
        "recheck_limited": any(d["repair_6h"] == "not_checked_limit"
                               for d in details),
        "problems": details,
        "read_only": True, "backfill_performed": 0,
        "warnings": [
            "Timer ativo agora nao confirma que esteve ativo durante todas as horas.",
            "Ate oito lacunas elegiveis sao verificadas via snapshots por consulta; "
            "as demais ficam sem conclusao, nunca sao tratadas como normais.",
            "dry_run_possible indica apenas dados tecnicamente disponiveis, "
            "nao autoriza reprocessamento automatico.",
            "Snapshots expirados pela retencao nao podem ser recriados por esta auditoria.",
        ],
    }


def main():
    from .mysql_sink import connection_from_env
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hours", type=int, choices=range(1,MAX_HOURS+1), default=24)
    p.add_argument("--utc-end", help="YYYY-MM-DDTHH:00:00 UTC")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    end = _parse_end(args.utc_end) if args.utc_end else None
    db = connection_from_env(read_timeout=30)
    try:
        with db.cursor() as cur:
            result = audit(cur, end, args.hours)
        db.rollback()
    finally:
        db.close()
    if args.json:
        print(json.dumps(result, ensure_ascii=False, default=str))
    else:
        print("ORBYFLOW SOC | COBERTURA HISTORICA SOMENTE LEITURA")
        print("UTC %s a %s completas=%d/%d ausentes=%d incompletas=%d "
              "recuperaveis_em_dry_run=%d" %
              (result["start_utc"], result["end_utc"],
               result["complete_6h"], result["expected_6h"],
               result["missing_6h"], result["incomplete_6h"],
               result["possible_repair_6h"]))
        for x in result["problems"]:
            print("UTC=%s 6h=%s %s/6 24h=%s %s/24 "
                  "snapshots_meta=%d/6 reparo=%s" %
                  (x["bucket_end"], x["state_6h"], x["available_6h"],
                   x["state_24h"], x["available_24h"],
                   x["snapshot_meta_6h"], x["repair_6h"]))
        for x in result["warnings"]:
            print("LIMITE: " + x)
        print("Nenhum timer, historico ou regra alterado.")


if __name__ == "__main__":
    main()
