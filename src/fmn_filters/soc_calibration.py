"""Auditoria SOC 6h/24h baseada em agregados fechados (SOMENTE SELECT).

Mede cobertura, pressao de candidatos, persistencia entre janelas rolantes
e cenarios mais conservadores. NAO estima taxa de falsos positivos sem
rotulagem humana; nem F4 e nem comportamento sao fontes independentes
quando alimentados pelo mesmo NetStream.

Nao altera limites, casos, filtros, Telegram ou mitigacao.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
import json

from .soc_notification_preview import _item, _strong, _select

WINDOW_HOURS = 6
MAX_WINDOWS = 24
MAX_FINDINGS = 12000
SCENARIOS = (
    ("Atual 24+ origens, 12+ fatias, 4+/6h", 24, 12, 4),
    ("Conservador 36+ origens, 18+ fatias, 5+/6h", 36, 18, 5),
    ("Rigoroso 48+ origens, 24+ fatias, 6/6h", 48, 24, 6),
)


def _signature(item):
    # A identidade eh do IP observado, nao de assinante CGNAT.
    return (item["direction"], item["protocol"], item["network"],
            item["kind"], item["ip"], item["port"])


def audit(cur, end=None, hours=24):
    """Auditoria somente de janelas previamente processadas e completas.

    O denominador de cobertura sao TODAS as horas esperadas no periodo,
    nao somente horas com sinais. Janela incompleta nao equivale a zero.
    Cenarios sao pos-filtros sobre achados gravados: nao medem recall.
    """
    if not isinstance(hours, int) or isinstance(hours, bool) or not 1 <= hours <= MAX_WINDOWS:
        raise ValueError("Periodo deve ser de 1 a 24 horas")
    if end is None:
        rows = _select(
            cur, "SELECT MAX(bucket_end) FROM orby_behavior_long_windows WHERE horizon=6"
        )
        if not rows or rows[0][0] is None:
            raise RuntimeError("Nao ha janelas 6h registradas para auditar")
        end = rows[0][0]
    if not isinstance(end, datetime) or end.tzinfo is not None or any(
            (end.minute, end.second, end.microsecond)):
        raise ValueError("Use fim UTC sem timezone e com hora cheia")

    start = end - timedelta(hours=hours)
    expected = {end - timedelta(hours=i) for i in range(hours)}
    rows = _select(
        cur, "SELECT bucket_end,state,available,observed,signals,reason "
             "FROM orby_behavior_long_windows WHERE horizon=6 "
             "AND bucket_end>%s AND bucket_end<=%s "
             "ORDER BY bucket_end DESC LIMIT %s",
        (start, end, MAX_WINDOWS + 1),
    )
    if len(rows) > hours or len(rows) > MAX_WINDOWS:
        raise RuntimeError("Janelas duplicadas/fora do limite; nao apresentar parcial")
    states = {}
    complete = []
    for at, state, available, observed, signals, reason in rows:
        if at not in expected or at in states:
            raise RuntimeError("Janelas malformadas no historico")
        states[at] = str(state)
        if state == "complete" and int(available) == WINDOW_HOURS:
            complete.append(at)
        else:
            states[at] = str(state) if state != "complete" else "incomplete"
    coverage = Counter(states.values())
    coverage["missing"] = len(expected - set(states))

    findings = []
    if complete:
        marks = ",".join(["%s"] * len(complete))
        sql = (
            "SELECT bucket_end,protocol,direction,kind,network,ip,port,"
            "peers,slices,records,detail "
            "FROM orby_behavior_long_findings WHERE horizon=6 "
            "AND bucket_end IN (" + marks + ") "
            "ORDER BY bucket_end DESC,records DESC LIMIT %s"
        )
        found = _select(cur, sql, tuple(sorted(complete)) + (MAX_FINDINGS + 1,))
        if len(found) > MAX_FINDINGS:
            raise RuntimeError("Limite de %d achados atingido; nenhum resultado parcial" % MAX_FINDINGS)
        for row in found:
            bucket, *rest = row
            if bucket not in complete:
                raise RuntimeError("Achado fora de janela completa")
            findings.append((bucket, _item(rest)))

    totals = Counter()
    first_stage = Counter()
    strong_by_sig = defaultdict(list)
    all_sigs = set()
    by_scenario = defaultdict(set)
    by_scenario_rows = Counter()
    for bucket, item in findings:
        direction = item["direction"]
        first_stage[direction] += 1
        all_sigs.add(_signature(item))
        if not all(k in item for k in ("active_hours", "qualified_hours", "low_volume")):
            totals["metadata_incomplete"] += 1
        if _strong(item):
            sig = _signature(item)
            strong_by_sig[sig].append((bucket, item))
            totals["strong_rows"] += 1
            for label, min_peers, min_slices, min_qualified in SCENARIOS:
                if (item["peers"] >= min_peers and item["slices"] >= min_slices
                        and item["qualified_hours"] >= min_qualified):
                    by_scenario_rows[label] += 1
                    by_scenario[label].add(sig)

    top = []
    for sig, observations in strong_by_sig.items():
        observations.sort(key=lambda value: value[0])
        latest, current = observations[-1]
        top.append({
            "direction": sig[0], "protocol": sig[1], "network": sig[2],
            "kind": sig[3], "ip": sig[4], "port": sig[5],
            "windows": len(observations), "first_bucket_utc": observations[0][0],
            "last_bucket_utc": latest, "max_peers": max(row["peers"] for _, row in observations),
            "last_peers": current["peers"], "last_qualified_hours": current["qualified_hours"],
        })
    top.sort(key=lambda x: (-x["windows"], -x["max_peers"], x["ip"], x["port"]))

    warnings = []
    if len(complete) != hours:
        warnings.append(
            "Cobertura de janelas 6h incompleta (%d/%d): lacunas nao sao horas normais." %
            (len(complete), hours)
        )
    warnings.append(
        "Os cenarios usam somente achados JA gravados acima dos filtros de "
        "preselecao: nao estimam falsos negativos nem sensibilidade a limites menores."
    )
    warnings.append(
        "Repeticoes sao de janelas 6h sobrepostas; nao representam ataques "
        "independentes. F4 ausente/desativado nao equivale a falha do comportamento."
    )
    warnings.append(
        "Falso positivo/verdadeiro positivo exige evidencias e rotulagem humana. "
        "Reputacao C2 e consumo NAT isolados nao confirmam ataque."
    )

    return {
        "start_utc": start, "end_utc": end, "hours_expected": hours,
        "windows_complete": len(complete),
        "window_states": {state: coverage[state] for state in
                          ("complete", "warming", "gap", "policy", "limit",
                           "incomplete", "missing") if coverage[state]},
        "preselected_findings": len(findings),
        "preselected_inbound": first_stage["in"],
        "preselected_outbound": first_stage["out"],
        "metadata_incomplete": totals["metadata_incomplete"],
        "strong_observations": totals["strong_rows"],
        "strong_unique_signatures": len(strong_by_sig),
        "strong_repeated_windows": totals["strong_rows"] - len(strong_by_sig),
        "scenarios": [
            {"name": label, "observations": by_scenario_rows[label],
             "unique_signatures": len(by_scenario[label])}
            for label, _, _, _ in SCENARIOS
        ],
        "top_signatures": top[:20], "warnings": warnings,
        "telegram_sent": 0, "read_only": True,
    }


def main():
    from .mysql_sink import connection_from_env
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hours", type=int, choices=range(1, MAX_WINDOWS+1), default=24)
    p.add_argument("--utc-end", default=None, help="Fim YYYY-MM-DDTHH:00:00 UTC")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    end = None
    if args.utc_end:
        try:
            end = datetime.strptime(args.utc_end, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            p.error("--utc-end requer YYYY-MM-DDTHH:00:00")
        if end.minute or end.second:
            p.error("--utc-end requer hora cheia")
    db = connection_from_env(read_timeout=15)
    try:
        with db.cursor() as cur:
            data = audit(cur, end, args.hours)
        db.rollback()
    finally:
        db.close()
    if args.json:
        print(json.dumps(data, default=str, ensure_ascii=False))
        return
    print("ORBYFLOW SOC | AUDITORIA SOMENTE LEITURA | %s a %s UTC" %
          (data["start_utc"], data["end_utc"]))
    print("Janelas completas=%d/%d estados=%s" %
          (data["windows_complete"], data["hours_expected"], data["window_states"]))
    print("Preselecionados=%d entrada=%d saida=%d; metadados incompletos=%d" %
          (data["preselected_findings"], data["preselected_inbound"],
           data["preselected_outbound"], data["metadata_incomplete"]))
    print("Forte=%d observacoes, %d assinaturas unicas, %d repeticoes de janela" %
          (data["strong_observations"], data["strong_unique_signatures"],
           data["strong_repeated_windows"]))
    for s in data["scenarios"]:
        print("Cenario: %s: observacoes=%d assinaturas=%d" %
              (s["name"], s["observations"], s["unique_signatures"]))
    for s in data["top_signatures"][:10]:
        print("Amostra: %s %s/%s %s janelas=%d pares_max=%d horas=%d/6" %
              (s["ip"], s["protocol"], s["port"], s["direction"],
               s["windows"], s["max_peers"], s["last_qualified_hours"]))
    for warning in data["warnings"]:
        print("LIMITE: " + warning)
    print("Nenhuma regra alterada; nenhuma notificacao enviada.")


if __name__ == "__main__":
    main()
