"""Observacao passiva de padroes TCP em F2 (Huawei). Nenhum bloqueio.
Contagens de destinos/portas e registros sao observadas, nunca extrapoladas.
Sem flags na F2: uma conversa nao prova SYN inicial, autenticacao ou ataque.
Janelas fechadas de 10 min UTC, uma face NetStream por sentido.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from ipaddress import ip_address, ip_network
import json

from . import firewall_audit, scan_policy
from .transit_customers import own_prefixes, validate_customers, validate_own_asns

WINDOW = 10
LAG = 3
MAX_ROWS = 150000
MAX_EVIDENCE = 50
HORIZONTAL_MIN = 5
VERTICAL_MIN = 8
RISK_PORTS = (21, 22, 23, 25, 110, 111, 135, 139, 143, 445, 465, 587, 993, 995,
              1433, 1521, 2323, 3306, 3389, 5432, 5900, 6379, 7547, 8291, 9200, 11211, 27017)
FIELDS = ("src_ip", "dst_ip", "dst_port", "input_if", "output_if", "records", "first", "last")
KINDS = {"horizontal": "Possível varredura horizontal", "vertical": "Possível varredura vertical",
         "smtp25": "Tráfego SMTP TCP/25 observado", "firewall": "Porta TCP sob auditoria"}


def networks(cfg, profile):
    own = own_prefixes(cfg, profile)
    customers = validate_customers(cfg.get("transit_customers", []), own)
    mapping = validate_own_asns(cfg.get("own_asn_prefixes", []), own)
    by_net = {str(ip_network(c)): a["asn"] for a in mapping for c in a["cidrs"]}
    return [(ip_network(c), "Rede própria" + (" / AS%d" % by_net[c] if c in by_net else ""))
            for c in map(lambda x: str(ip_network(x)), own)] + [
        (ip_network(c), "%s / AS%d" % (a["name"], a["asn"]))
        for a in customers for c in a["cidrs"]]


def closed_end(now=None):
    now = now or datetime.now(timezone.utc)
    t = now.astimezone(timezone.utc).replace(tzinfo=None, second=0, microsecond=0) - timedelta(minutes=LAG)
    return t.replace(minute=t.minute // WINDOW * WINDOW)


def query(cfg, nets, begin, end, direction, *, automatic=True, source_ip=None, target_ip=None, port=None, audit_ports=(), policy=None):
    if cfg["source"] != "huawei" or direction not in ("in", "out"):
        raise ValueError("observação disponível para Huawei")
    indexes = cfg["observation_ifindexes"].get(direction, [])
    if not indexes or any(type(i) is not int or i <= 0 for i in indexes):
        raise ValueError("configure os ifIndexes das bordas")
    if not nets or not timedelta(0) < end - begin <= timedelta(hours=2):
        raise ValueError("configure redes monitoradas e janela de até 2 horas")
    ipcol, iface, face = ("dst_ip", "input_if", 0) if direction == "in" else ("src_ip", "output_if", 1)
    where = ["source='huawei'", "bucket_utc >= %s", "bucket_utc < %s",
             "netflow_direction=%s", iface + " IN (" + ",".join(["%s"] * len(indexes)) + ")",
             "protocol IN ('tcp','6')", "dst_port>0"]
    params = [begin, end, face, *indexes]
    clauses = []
    for n, _ in nets:
        clauses.append("(LENGTH(INET6_ATON(" + ipcol + "))=%s AND INET6_ATON(" + ipcol +
                       ") BETWEEN UNHEX(%s) AND UNHEX(%s))")
        params.extend((len(n.network_address.packed), n.network_address.packed.hex(), n.broadcast_address.packed.hex()))
    where.append("(" + " OR ".join(clauses) + ")")
    if automatic:
        selected = sorted(set(RISK_PORTS) | set(audit_ports) | set((policy or scan_policy.DEFAULT)['extra_ports']))
        where.append("(dst_port<=1024 OR dst_port IN (" + ",".join(["%s"] * len(selected)) + "))")
        params.extend(selected)
    elif not (source_ip or target_ip or port is not None):
        raise ValueError("informe pelo menos um IP ou uma porta TCP")
    for col, ip in (("src_ip", source_ip), ("dst_ip", target_ip)):
        if ip:
            where.append(col + "=%s")
            params.append(str(ip_address(ip)))
    if port is not None:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("porta de destino entre 1 e 65535")
        where.append("dst_port=%s")
        params.append(port)
    sql = ("SET STATEMENT max_statement_time=20 FOR SELECT src_ip,dst_ip,dst_port,input_if,output_if,"
           "SUM(flow_records),MIN(bucket_utc),MAX(bucket_utc) FROM orby_ip_pairs_minute WHERE "
           + " AND ".join(where) + " GROUP BY src_ip,dst_ip,dst_port,input_if,output_if LIMIT %s")
    return sql, tuple(params + [MAX_ROWS + 1])


def read_rows(cur, cfg, nets, begin, end, direction, **kw):
    sql, params = query(cfg, nets, begin, end, direction, **kw)
    cur.execute(sql, params)
    raw = cur.fetchall()
    if len(raw) > MAX_ROWS:
        raise RuntimeError("limite de linhas excedido; janela não analisada parcialmente")
    return [dict(zip(FIELDS, row)) for row in raw]


def annotate(rows, nets, direction):
    @lru_cache(maxsize=MAX_ROWS)
    def label(ip):
        a = ip_address(ip)
        return next((name for n, name in nets if a.version == n.version and a in n), "")
    col = "dst_ip" if direction == "in" else "src_ip"
    for r in rows:
        yield {**r, "network": label(r[col]), "direction": direction}


def evidence(row):
    return {**row, "records": int(row["records"]),
            "first": str(row["first"]), "last": str(row["last"])}


def findings(rows, direction, audit_rules=(), policy=None, end=None):
    """Agrupa pares efetivamente observados; registros nao equivalem a conexoes."""
    policy = policy or scan_policy.DEFAULT
    risk_ports = set(RISK_PORTS) | set(policy['extra_ports'])
    end = end or closed_end()
    horizontal, vertical, smtp, audit = (defaultdict(list) for _ in range(4))
    for r in rows:
        if r["records"] <= 0 or not r.get("network"):
            continue
        matched = firewall_audit.matches(r, direction, audit_rules)
        if matched:
            audit[(r["src_ip"], str(r["dst_port"]))].append({**r, "audit_rules": matched})
        if r["dst_port"] == 25:
            smtp[(r["src_ip"], "25")].append(r)
        elif r["dst_port"] in risk_ports:
            horizontal[(r["src_ip"], str(r["dst_port"]))].append(r)
        if 1 <= r["dst_port"] <= 1024 or r["dst_port"] in risk_ports:
            vertical[(r["src_ip"], r["dst_ip"])].append(r)
    out = []
    for kind, groups, threshold in (("horizontal", horizontal, policy["horizontal_min"]),
                                    ("vertical", vertical, policy["vertical_min"]),
                                    ("smtp25", smtp, 1), ("firewall", audit, 1)):
        for (src, key), group in groups.items():
            destinations = len({r["dst_ip"] for r in group})
            ports = len({r["dst_port"] for r in group})
            if (destinations if kind in ("horizontal", "smtp25", "firewall") else ports) < threshold:
                continue
            ordered = sorted(group, key=lambda r: (-r["records"], r["dst_ip"], r["dst_port"],
                                                   r["input_if"], r["output_if"]))
            out.append({"direction": direction, "kind": kind, "src_ip": src, "target_key": key,
                        "destinations": destinations, "ports": ports,
                        "severity": "informativo" if kind == "smtp25" and direction == "in" else "suspeito",
                        "horizontal_pattern": kind in ("horizontal", "smtp25") and destinations >= policy["horizontal_min"],
                        "criteria": {"horizontal_min": policy["horizontal_min"], "vertical_min": policy["vertical_min"]},
                        **scan_policy.annotate(group, direction, policy["known"], end),
                        "policy_review": kind == "firewall" or (kind == "smtp25" and direction == "out"),
                        "audit_rules": sorted({name for r in group for name in r.get("audit_rules", [])}),
                        "records": sum(int(r["records"]) for r in group),
                        "networks": sorted({r["network"] for r in group}),
                        "evidence": [evidence(r) for r in ordered[:MAX_EVIDENCE]],
                        "truncated": len(ordered) > MAX_EVIDENCE})
    return sorted(out, key=lambda r: (r["kind"], r["src_ip"], r["target_key"]))


def run(db, cfg, profile, end=None, dry_run=False, audit_rules=(), policy=None):
    end = end or closed_end()
    begin = end - timedelta(minutes=WINDOW)
    nets = networks(cfg, profile)
    observed, signals = 0, []
    try:
        with db.cursor() as cur:
            import os
            certified = None
            if os.getenv("ORBYMON_SCAN_BACKEND") == "certified":
                from .scan_certificate import certified_window
                certified = certified_window(
                    cur, cfg, nets, begin, end,
                    audit_rules, policy
                )

            for direction in ("in", "out"):
                ports = [r["port"] for r in audit_rules if r["enabled"] and r["direction"] in (direction, "both")]
                rows = (
                    certified[direction]
                    if certified is not None
                    else read_rows(cur, cfg, nets, begin, end, direction, audit_ports=ports, policy=policy)
                )
                import os
                if os.environ.get("ORBYMON_SCAN_BACKEND") == "guarded":
                    from .scan_backend import guarded_rows
                    rows = guarded_rows(
                        rows, cfg, nets, begin, end,
                        direction, ports, policy
                    )
                observed += len(rows)
                signals.extend(findings(annotate(rows, nets, direction), direction, audit_rules, policy, end))
            if not dry_run:
                # Substituicao atomica da janela; reexecutar nao duplica suspeitas.
                cur.execute("DELETE FROM orby_scan_findings WHERE bucket_end=%s", (end,))
                for f in signals:
                    cur.execute("""INSERT INTO orby_scan_findings
(bucket_end,direction,kind,src_ip,target_key,destinations,ports,records,detail)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                                (end, f["direction"], f["kind"], f["src_ip"], f["target_key"],
                                 f["destinations"], f["ports"], f["records"],
                                 json.dumps(f, ensure_ascii=False)))
                cur.execute("""INSERT INTO orby_scan_windows(bucket_end,observed,signals,checked_at)
VALUES (%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE
observed=VALUES(observed),signals=VALUES(signals),checked_at=VALUES(checked_at)""",
                            (end, observed, len(signals)))
                cur.execute("DELETE FROM orby_scan_findings WHERE bucket_end < %s", (end - timedelta(days=30),))
                cur.execute("DELETE FROM orby_scan_windows WHERE bucket_end < %s", (end - timedelta(days=30),))
        if not dry_run:
            db.commit()
    except Exception:
        db.rollback()
        raise
    print("scan_watch UTC %s a %s: %d pares/portas/interfaces TCP observados, %d sinais; dry_run=%s"
          % (begin, end, observed, len(signals), dry_run))
    if observed == 0:
        print("Sem pares elegíveis observados: não comprova ausência de varredura.")
    return signals


def main(argv=None):
    from .bidir_config import read_config, load_profile
    from .mysql_sink import connection_from_env
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", default="/etc/orbymon/bidir.json")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    cfg = read_config(args.config)
    db = connection_from_env()
    try:
        run(db, cfg, load_profile(cfg), dry_run=args.dry_run, audit_rules=firewall_audit.load(), policy=scan_policy.load())
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
