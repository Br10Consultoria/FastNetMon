"""Correlação SOMENTE OBSERVACIONAL de tráfego OrbyFlow F4, sem bloqueio/Telegram.

Fonte: orby_flow_minute (Huawei), já deduplicada por sentido e escopo no
rollup, com contadores expandidos UMA vez por counter_multiplier.
- Pacotes/bytes = estimativas NetStream, não pacotes de flags específicas.
- Flows = registros agregados do coletor, não novas conexões TCP.
- IPs remotos únicos no grupo de cinco minutos, não sessões/usuários.
- Portas efêmeras podem ter sido reduzidas a 0 no rollup.
- Mesmo uma anomalia persistente não comprova ataque/indisponibilidade.

Não confundir existência de registros F4 com cobertura integral do exportador:
métrica de completude só considera minutos presentes no rollup. Nenhum aviso
pode ser automaticamente disparado com essa informação isolada.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import ipaddress
import json
import math
import statistics
import sys
import time

WINDOW_MINUTES = 5
WINDOW_SECONDS = WINDOW_MINUTES * 60
MIN_BASELINE_SAMPLES = 12
MIN_CURRENT_WINDOWS = 3
MAX_BASELINE_HOURS = 72
MAX_DETAIL_QUERY_SECONDS = 4
MAX_TOTAL_QUERY_SECONDS = 90
INITIAL_CHUNK_MINUTES = 60
MIN_CHUNK_MINUTES = 5
MAX_QUERY_OPERATIONS = 120
MAX_RESULT_WINDOWS = 1200
ALLOWED_SCOPES = ("dedicated", "cgnat_pool", "cgnat_private")
ALLOWED_PROTOCOLS = ("tcp", "udp", "icmp", "icmpv6", "gre", "esp")


def percentile(values, fraction=0.95):
    values = sorted(float(x) for x in values)
    if not values:
        return None
    n = len(values)
    # nearest-rank: conservador para listas curtas e p95
    return values[max(0, math.ceil(n * fraction) - 1)]


def _num(value, label):
    if isinstance(value, bool) or not isinstance(value, (float, int, Decimal)):
        raise ValueError(f"{label} precisa ser contador numérico")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{label} precisa ser finito e não negativo")
    return number


def metrics(row):
    """Taxas médias calculadas pelo intervalo *inteiro* de 300 segundos."""
    packets = _num(row["packets"], "pacotes")
    nbytes = _num(row["bytes"], "bytes")
    flows = _num(row["flows"], "fluxos")
    remotes = _num(row["remotes"], "remotos distintos")
    ports = _num(row.get("remote_ports", 0), "portas remotas distintas")
    minutes = int(_num(row["observed_minutes"], "minutos observados"))
    if minutes > WINDOW_MINUTES:
        raise ValueError("mais minutos que a duração da janela")
    return {
        "bucket_utc": row["bucket_utc"],
        "packets_estimated": packets,
        "bytes_estimated": nbytes,
        "flows_observed": flows,
        "unique_remote_ips": int(remotes),
        "remote_ports_observed": int(ports),
        "observed_minutes": minutes,
        "minutes_expected": WINDOW_MINUTES,
        "minutes_visible_ratio": minutes / WINDOW_MINUTES,
        "pps_estimated": packets / WINDOW_SECONDS,
        "mbps_estimated": nbytes * 8 / WINDOW_SECONDS / 1e6,
        "flow_records_per_s": flows / WINDOW_SECONDS,
    }


def validate_policy(raw):
    """Limiar por rede, explicitamente calibrado pelo operador. Nunca padrão."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("política de correlação deve ser objeto JSON")
    required = ("min_pps", "min_mbps", "min_remote_ips",
                "pps_over_baseline_p95", "remotes_over_baseline_p95")
    if set(raw) != set(required):
        raise ValueError("política exige exatamente " + ", ".join(required))
    out = {key: _num(raw[key], key) for key in required}
    if (out["min_pps"] <= 0 or out["min_mbps"] < 0 or
        out["min_remote_ips"] < 1 or
        out["pps_over_baseline_p95"] <= 1 or
        out["remotes_over_baseline_p95"] <= 1):
        raise ValueError("limiares de política devem ser positivos e razões maiores que 1")
    return out


def correlate(current, baseline, *, counter_multiplier=None, source="huawei",
              direction="in", scope="dedicated", local_ip="", protocol="udp", policy=None,
              edge_dedup_confirmed=False):
    """Avalia anomalias, SEM decidir que houve ataque nem permitir Telegram.

    São dados observados de um único alvo, escopo, sentido e protocolo.
    O baseline é comparável apenas se contiver suficientes janelas completas.
    Limiares relativos abaixo sinalizam INVESTIGAÇÃO, não ataques e não são
    regras para produção. Serão calibrados contra tráfego local e falsos
    positivos antes de permitir notificações automatizadas.
    """
    if source != "huawei" or direction not in ("in", "out") or scope not in ALLOWED_SCOPES:
        raise ValueError("fonte, sentido ou escopo inválidos")
    if protocol not in ALLOWED_PROTOCOLS:
        raise ValueError("protocolo não suportado pela avaliação")
    ipaddress.ip_address(local_ip)
    if type(edge_dedup_confirmed) is not bool:
        raise ValueError("edge_dedup_confirmed precisa ser booleano")
    scale_ok = (type(counter_multiplier) in (int, float)
                and math.isfinite(counter_multiplier) and counter_multiplier > 0)
    measured = sorted((metrics(row) for row in current), key=lambda x: x["bucket_utc"])
    historical = sorted((metrics(row) for row in baseline), key=lambda x: x["bucket_utc"])
    good = [row for row in historical if row["observed_minutes"] == WINDOW_MINUTES]
    recent = measured[-MIN_CURRENT_WINDOWS:]
    # Exigir três janelas fechadas e contíguas; três amostras separadas por
    # horas não demonstram persistência. Datas devem ser UTC ingênuas F4.
    sequence_ok = len(recent) == MIN_CURRENT_WINDOWS and all(
        isinstance(row["bucket_utc"], datetime) for row in recent)
    if sequence_ok:
        sequence_ok = all(
            recent[i]["bucket_utc"] - recent[i - 1]["bucket_utc"]
            == timedelta(minutes=WINDOW_MINUTES)
            for i in range(1, len(recent)))
    complete = (sequence_ok and all(
        row["observed_minutes"] == WINDOW_MINUTES for row in recent))
    baseline_ok = len(good) >= MIN_BASELINE_SAMPLES
    base = {
        metric: {"p50": statistics.median([w[metric] for w in good]),
                 "p95": percentile([w[metric] for w in good])}
        for metric in ("pps_estimated", "mbps_estimated", "flow_records_per_s", "unique_remote_ips")
    } if baseline_ok else {}
    reasons = []
    if not scale_ok:
        reasons.append("counter_multiplier ausente/inválido: escala das taxas não validada")
    if not edge_dedup_confirmed:
        reasons.append("direção de exportação não deduplicada comprovadamente: possível contagem dupla das faces NetStream")
    if not complete:
        reasons.append("menos de três janelas completas consecutivas de cinco minutos")
    if not baseline_ok:
        reasons.append("baseline insuficiente: mínimo de 12 janelas completas, mesma entidade/sentido/protocolo")
    # Uma lacuna na exportação não pode ser indistinguível de minuto ocioso:
    # nunca declarar cobertura do exportador usando somente rollup.
    configured = validate_policy(policy)
    corroborated = False
    evidence = {}
    if complete and baseline_ok and scale_ok:
        evidence = {
            "observed_vs_baseline": [{
                "bucket_utc": w["bucket_utc"].isoformat() if isinstance(w["bucket_utc"], datetime) else str(w["bucket_utc"]),
                "pps_estimated": w["pps_estimated"],
                "mbps_estimated": w["mbps_estimated"],
                "flow_records_per_s": w["flow_records_per_s"],
                "unique_remote_ips": w["unique_remote_ips"],
                "pps_over_p95": (w["pps_estimated"] / base["pps_estimated"]["p95"]
                                 if base["pps_estimated"]["p95"] else None),
                "remotes_over_p95": (w["unique_remote_ips"] / base["unique_remote_ips"]["p95"]
                                     if base["unique_remote_ips"]["p95"] else None),
            } for w in recent]
        }
        if configured is not None and edge_dedup_confirmed:
            corroborated = all(
                x["pps_estimated"] >= configured["min_pps"]
                and x["mbps_estimated"] >= configured["min_mbps"]
                and x["unique_remote_ips"] >= configured["min_remote_ips"]
                and x["pps_over_p95"] is not None
                and x["pps_over_p95"] >= configured["pps_over_baseline_p95"]
                and x["remotes_over_p95"] is not None
                and x["remotes_over_p95"] >= configured["remotes_over_baseline_p95"]
                for x in evidence["observed_vs_baseline"])
            reasons.append("limiares específicos, configurados pelo operador, avaliados em três janelas")
        else:
            reasons.append("sem limiares calibrados para este alvo: relatório apenas quantitativo")
    status = ("insufficient_data" if not (scale_ok and baseline_ok and complete and edge_dedup_confirmed) else
              "baseline_ready_for_calibration" if configured is None else
              "correlated_candidate_unverified" if corroborated else
              "criteria_not_met")
    return {
        "schema": "attack_evidence_observe_v1",
        "source": source, "target": local_ip, "scope": scope,
        "direction": direction, "protocol": protocol,
        "window_seconds": WINDOW_SECONDS,
        "counter_multiplier_applied_upstream": counter_multiplier if scale_ok else None,
        "edge_direction_verified": edge_dedup_confirmed,
        "baseline_complete_windows": len(good),
        "baseline": base, "recent": recent,
        "operator_policy": configured,
        "evidence": evidence, "status": status,
        "reasons": reasons,
        "limitations": [
            "Sem comprovação independente da cobertura/saúde do exportador Huawei",
            "Sem contagem de pacotes por flag TCP; flags agregadas de fluxo não equivalem a SYN/ACK PPS",
            "Registros NetStream não são conexões TCP estabelecidas",
            "Portas efêmeras podem ser 0 por retenção de cardinalidade; não usar diversidade de portas para decisão",
            "Baseline é do próprio alvo nas horas anteriores, não baseline sazonal/mesmo horário de vários dias",
            "Sinais não provam ataque, autoria ou impacto no serviço/host",
        ],
        "confidence": "not_confirmed",
        "telegram_allowed": False,  # deliberadamente não acoplado a qualquer notificador
        "mitigation_allowed": False,
    }


# Janela fixa de 5 minutos em UTC, sem dupla contagem de faces. A chave
# inclui IP local e escopo explícitos. SQL agrega IPs remotos de forma EXATA
# dentro da janela, sem somar COUNT DISTINCT de minutos individuais.
SQL_5M = """
SELECT TIMESTAMP(DATE(bucket_utc),
                 MAKETIME(HOUR(bucket_utc), FLOOR(MINUTE(bucket_utc)/5)*5, 0)) AS win,
       SUM(packets) AS packets, SUM(bytes) AS bytes, SUM(flows) AS flows,
       COUNT(DISTINCT remote_ip) AS remotes,
       COUNT(DISTINCT CASE WHEN remote_port>0 THEN remote_port END) AS remote_ports,
       COUNT(DISTINCT bucket_utc) AS observed_minutes
FROM orby_flow_minute FORCE INDEX (ix_flow_local_time)
WHERE source=%s AND direction=%s AND scope=%s AND local_ip=%s AND protocol=%s
      AND bucket_utc >= %s AND bucket_utc < %s
GROUP BY win ORDER BY win
"""
SQL_GLOBAL = """
SELECT TIMESTAMP(DATE(bucket_utc),
                 MAKETIME(HOUR(bucket_utc), FLOOR(MINUTE(bucket_utc)/5)*5, 0)) AS win,
       COUNT(DISTINCT bucket_utc) AS minutes_visible
FROM orby_flow_agg_minute
WHERE source=%s AND direction=%s AND bucket_utc >= %s AND bucket_utc < %s
GROUP BY win ORDER BY win
"""


def _is_statement_timeout(exc):
    # MariaDB 1969: Query execution was interrupted (max_statement_time exceeded).
    # Outros erros de banco não devem ser silenciosamente ocultados.
    return bool(getattr(exc, "args", None) and exc.args[0] == 1969)


def _require_aligned(begin, end):
    if not isinstance(begin, datetime) or not isinstance(end, datetime) or not begin < end:
        raise ValueError("intervalo UTC inválido")
    if (begin.tzinfo is not None or end.tzinfo is not None or
            any(x.second or x.microsecond or x.minute % MIN_CHUNK_MINUTES
                for x in (begin, end))):
        raise ValueError("intervalo deve usar UTC sem tzinfo e fronteiras de 5 minutos")
    if end - begin > timedelta(hours=MAX_BASELINE_HOURS + 1):
        raise ValueError("intervalo acima do limite de baseline + janela recente")


def fetch_windows(db, source, direction, scope, local_ip, protocol, begin, end):
    """Consulta o F4 em blocos indexados e limitados; falha sem emitir resultado parcial.

    O F4 detalhado pode ter milhões de pares numa janela de 24h. A consulta
    anterior agregava todo o dia, perdendo o benefício de limitar a varredura
    por intervalos. Aqui usamos índice (local_ip,bucket_utc), blocos de
    60 minutos e divisão recursiva até 5 minutos apenas em erro 1969.
    Um orçamento total limita a pressão no MariaDB de produção.
    """
    _require_aligned(begin, end)
    if source != "huawei" or direction not in ("in", "out") or scope not in ALLOWED_SCOPES:
        raise ValueError("fonte, direção ou escopo inválidos")
    if protocol not in ALLOWED_PROTOCOLS:
        raise ValueError("protocolo inválido")
    ipaddress.ip_address(local_ip)
    cur = db.cursor()
    started = time.monotonic()
    operations = 0
    windows = []

    def remaining():
        return MAX_TOTAL_QUERY_SECONDS - (time.monotonic() - started)

    def query(sql, args, upper_seconds):
        nonlocal operations
        available = remaining()
        if available <= 0 or operations >= MAX_QUERY_OPERATIONS:
            raise RuntimeError("orçamento de consulta esgotado; reduza --baseline-hours "
                               "ou use período com menos tráfego. Nenhum resultado parcial foi usado.")
        operations += 1
        # Nunca remova o timeout: cada SELECT é interrompido pelo banco.
        timeout = min(float(upper_seconds), available)
        if timeout <= 0:
            raise RuntimeError("orçamento de consulta esgotado")
        cur.execute("SET STATEMENT max_statement_time=%.3f FOR " % timeout + sql, args)
        return cur.fetchall()

    def read_piece(left, right):
        args = (source, direction, scope, local_ip, protocol, left, right)
        try:
            rows = query(SQL_5M, args, MAX_DETAIL_QUERY_SECONDS)
        except Exception as exc:
            if not _is_statement_timeout(exc):
                raise
            span = int((right - left).total_seconds() // 60)
            if span <= MIN_CHUNK_MINUTES:
                raise RuntimeError(
                    "consulta F4 excede timeout mesmo em janela de 5 minutos; "
                    "precisa revisar índice/cardinalidade do IP antes de prosseguir"
                ) from exc
            split = max(MIN_CHUNK_MINUTES, (span // (2 * MIN_CHUNK_MINUTES)) * MIN_CHUNK_MINUTES)
            middle = left + timedelta(minutes=split)
            if not left < middle < right:
                raise RuntimeError("não foi possível dividir a janela F4") from exc
            return read_piece(left, middle) + read_piece(middle, right)
        if len(rows) > int((right - left).total_seconds() / WINDOW_SECONDS):
            raise RuntimeError("F4 retornou janelas duplicadas; investigação interrompida")
        return rows

    # A tabela agregada é menor, mas uma consulta global de 24h ainda
    # pode exceder 5 s. Também deve reduzir a janela sem elevar timeout.
    def read_global_piece(left, right):
        try:
            rows = query(SQL_GLOBAL, (source, direction, left, right), 5)
        except Exception as exc:
            if not _is_statement_timeout(exc):
                raise
            span = int((right - left).total_seconds() // 60)
            if span <= MIN_CHUNK_MINUTES:
                raise RuntimeError("agregado global excede timeout em janela de 5 minutos") from exc
            split = max(MIN_CHUNK_MINUTES, (span // (2 * MIN_CHUNK_MINUTES)) * MIN_CHUNK_MINUTES)
            middle = left + timedelta(minutes=split)
            return read_global_piece(left, middle) + read_global_piece(middle, right)
        if len(rows) > int((right - left).total_seconds() / WINDOW_SECONDS):
            raise RuntimeError("agregado global retornou janelas duplicadas")
        return rows

    global_rows = read_global_piece(begin, end)
    source_minutes = {r[0]: int(r[1]) for r in global_rows}
    if len(source_minutes) != len(global_rows):
        raise RuntimeError("agregado global repetiu janelas entre blocos")

    pos = begin
    while pos < end:
        right = min(pos + timedelta(minutes=INITIAL_CHUNK_MINUTES), end)
        windows.extend(read_piece(pos, right))
        if len(windows) > MAX_RESULT_WINDOWS:
            raise RuntimeError("consulta excedeu limite de janelas; nenhuma saída parcial")
        pos = right

    if len({r[0] for r in windows}) != len(windows):
        raise RuntimeError("janelas duplicadas entre blocos; investigação interrompida")
    windows.sort(key=lambda r: r[0])
    out = []
    for w in windows:
        out.append(dict(zip(
            ("bucket_utc", "packets", "bytes", "flows", "remotes",
             "remote_ports", "observed_minutes"), w)))
        out[-1]["source_visible_minutes"] = source_minutes.get(w[0], 0)
        # F2/F4 podem não cobrir todos os minutos de uma janela.
        out[-1]["observed_minutes"] = min(int(w[-1]), int(source_minutes.get(w[0], 0)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="OrbyFlow: evidências de ataque, APENAS observação")
    ap.add_argument("--ip", required=True, help="IP da rede local que deve ser investigado")
    ap.add_argument("--direction", choices=("in", "out"), required=True)
    ap.add_argument("--scope", choices=ALLOWED_SCOPES, required=True)
    ap.add_argument("--protocol", choices=ALLOWED_PROTOCOLS, required=True)
    ap.add_argument("--baseline-hours", type=int, default=24, help="entre 2 e 72 horas")
    ap.add_argument("--config", default="/etc/orbymon/bidir.json")
    ap.add_argument("--policy", help="JSON com limites calibrados por alvo/escopo; sem ele, só observa")
    args = ap.parse_args(argv)
    try:
        if not 2 <= args.baseline_hours <= MAX_BASELINE_HOURS:
            raise ValueError("baseline-hours entre 2 e 72 horas")
        local_ip = str(ipaddress.ip_address(args.ip))
        from .bidir_config import read_config
        from .mysql_sink import connection_from_env
        cfg = read_config(args.config)
        if cfg.get("source") != "huawei":
            raise ValueError("somente a fonte Huawei F4 está habilitada neste relatório")
        end = datetime.now(timezone.utc).replace(tzinfo=None, second=0, microsecond=0)
        end = end.replace(minute=end.minute // WINDOW_MINUTES * WINDOW_MINUTES)
        recent_start = end - timedelta(minutes=WINDOW_MINUTES * MIN_CURRENT_WINDOWS)
        start = recent_start - timedelta(hours=args.baseline_hours)
        db = connection_from_env()
        try:
            windows = fetch_windows(db, "huawei", args.direction, args.scope,
                                    local_ip, args.protocol, start, end)
        finally:
            db.close()
        policy = None
        if args.policy:
            from pathlib import Path
            with Path(args.policy).open(encoding="utf-8") as fp:
                policy = json.load(fp)
        report = correlate(
            [w for w in windows if recent_start <= w["bucket_utc"] < end],
            [w for w in windows if w["bucket_utc"] < recent_start],
            counter_multiplier=cfg.get("counter_multiplier"),
            direction=args.direction, scope=args.scope,
            local_ip=local_ip, protocol=args.protocol, policy=policy,
            edge_dedup_confirmed=bool(cfg.get("strict_edge_direction")) and
            bool(cfg.get("observation_ifindexes", {}).get(args.direction)))
        report["time_window_utc"] = [recent_start.isoformat(), end.isoformat()]
        report["baseline_start_utc"] = start.isoformat()
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0
    except Exception as exc:
        print("evidência indisponível (sem alertar): " + str(exc)[:300], file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
