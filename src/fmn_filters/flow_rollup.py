"""Rollup bidirecional por minuto com identificacao do IP privado do assinante.

Le os mesmos arquivos nfcapd da fase 2, mas classifica cada fluxo:
  in  = origem externa  -> destino em nossa rede (ataque recebido)
  out = origem em nossa rede -> destino externo   (ataque originado)
Fluxos entre dois IPs nossos (internal) ou entre dois externos (transit) sao
descartados e contados. Para IPs de pool CGNAT, o IP interno do assinante e
obtido do log NAT do A10 (receptor a10_nat); sem mapeamento fica vazio e o
fluxo e contado como nao resolvido. Nunca se deduz assinante por aproximacao.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import os
import sys
import time

from .a10_nat import LookupFailure, lookup_many
from .bidir_config import DEFAULT_CONFIG, build_scopes, keep_port_set, read_config
from .ingest_nfcapd import ROOT, candidates, decode_file
from .mysql_sink import connection_from_env, is_connection_lost, reconnect as reconnect_db
from .parsers import parse_record
from . import f4_outbox
from .scopes import SCOPE_POOL

INSERT_SQL = """INSERT INTO orby_flow_minute (source,bucket_utc,direction,scope,pool,local_ip,
subscriber_ip,remote_ip,protocol,local_port,remote_port,input_if,output_if,
packets,bytes,syn_packets,zero_port_packets,flows) VALUES (""" + ",".join(["%s"] * 18) + """)
ON DUPLICATE KEY UPDATE packets=packets+VALUES(packets),bytes=bytes+VALUES(bytes),
syn_packets=syn_packets+VALUES(syn_packets),zero_port_packets=zero_port_packets+VALUES(zero_port_packets),
flows=flows+VALUES(flows),pool=VALUES(pool)"""


AGG_SQL = {
    "agg": """INSERT INTO orby_flow_agg_minute (source,bucket_utc,direction,scope,protocol,edge_if,packets,bytes,
syn_packets,zero_port_packets,flows) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE
packets=packets+VALUES(packets),bytes=bytes+VALUES(bytes),syn_packets=syn_packets+VALUES(syn_packets),
zero_port_packets=zero_port_packets+VALUES(zero_port_packets),flows=flows+VALUES(flows)""",
    "ip": """INSERT INTO orby_flow_ip_minute (source,bucket_utc,direction,scope,local_ip,subscriber_ip,pool,packets,bytes,
flows,remotes) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE packets=packets+VALUES(packets),
bytes=bytes+VALUES(bytes),flows=flows+VALUES(flows),remotes=GREATEST(remotes,VALUES(remotes)),pool=VALUES(pool)""",
    "port": """INSERT INTO orby_flow_port_5m (source,bucket_utc,direction,protocol,local_port,remote_port,packets,bytes,
zero_port_packets,flows) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE packets=packets+VALUES(packets),
bytes=bytes+VALUES(bytes),zero_port_packets=zero_port_packets+VALUES(zero_port_packets),flows=flows+VALUES(flows)""",
    "remote": """INSERT INTO orby_flow_remote_5m (source,bucket_utc,direction,protocol,remote_ip,packets,bytes,flows,locals)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE packets=packets+VALUES(packets),bytes=bytes+VALUES(bytes),
flows=flows+VALUES(flows),locals=GREATEST(locals,VALUES(locals))""",
}
AGG_RETENTION_DAYS = {"orby_flow_agg_minute": 7, "orby_flow_ip_minute": 7, "orby_flow_port_5m": 7,
                      "orby_flow_remote_5m": 7}


def aggregates(rows):
    """Agregados para os dashboards a partir das linhas de um arquivo (mesma ordem de colunas do INSERT_SQL)."""
    agg, ip, port, rem = {}, {}, {}, {}
    ip_remotes, rem_locals = {}, {}
    for (src, bucket, direction, scope, pool, local_ip, sub, remote_ip, proto, lport, rport, in_if, out_if,
         packets, nbytes, syn, zero, flows) in rows:
        b5 = bucket.replace(minute=bucket.minute - bucket.minute % 5)
        edge = in_if if direction == "in" else out_if
        a = agg.setdefault((src, bucket, direction, scope, proto, edge), [0.0, 0.0, 0.0, 0.0, 0])
        a[0] += packets; a[1] += nbytes; a[2] += syn; a[3] += zero; a[4] += flows
        k = (src, bucket, direction, scope, local_ip, sub)
        i = ip.setdefault(k, [pool, 0.0, 0.0, 0])
        i[0] = pool or i[0]; i[1] += packets; i[2] += nbytes; i[3] += flows
        ip_remotes.setdefault(k, set()).add(remote_ip)
        p = port.setdefault((src, b5, direction, proto, lport, rport), [0.0, 0.0, 0.0, 0])
        p[0] += packets; p[1] += nbytes; p[2] += zero; p[3] += flows
        rk = (src, b5, direction, proto, remote_ip)
        r = rem.setdefault(rk, [0.0, 0.0, 0])
        r[0] += packets; r[1] += nbytes; r[2] += flows
        rem_locals.setdefault(rk, set()).add(local_ip)
    return {
        "agg": [k + tuple(v) for k, v in agg.items()],
        "ip": [k + tuple(v) + (len(ip_remotes[k]),) for k, v in ip.items()],
        "port": [k + tuple(v) for k, v in port.items()],
        "remote": [k + tuple(v) + (len(rem_locals[k]),) for k, v in rem.items()],
    }


def _public(ip):
    try:
        return ip_address(ip).is_global
    except ValueError:
        return False


def aggregate(records, source, scopes, cfg, resolve=None):
    """Retorna (linhas, estatisticas).

    O resolvedor retorna [ip_interno, porta], None (consulta OK sem mapeamento)
    ou LookupFailure (consulta indisponivel/incompleta).
    """
    keep = keep_port_set(cfg)
    mult = float(cfg["counter_multiplier"])
    obs = cfg["observation_ifindexes"]
    stats = defaultdict(int)
    pending = []
    wanted = {}
    for raw in records:
        if str(raw.get("type", "")).upper() == "EVENT" and "kind" not in raw:
            continue
        try:
            event = parse_record(raw, assume_utc=True)
        except (ValueError, TypeError):
            stats["registros_invalidos"] += 1
            continue
        if event is None or event.kind != "flow":
            continue
        stats["fluxos"] += 1
        src_scope, src_pool, _ = scopes.classify(event.src_ip)
        dst_scope, dst_pool, _ = scopes.classify(event.dst_ip)
        src_local, dst_local = scopes.is_local(event.src_ip), scopes.is_local(event.dst_ip)
        if src_local and dst_local:
            stats["internos_descartados"] += 1
            continue
        if not src_local and not dst_local:
            stats["transito_descartado"] += 1
            continue
        if dst_local:
            direction, local, remote = "in", (event.dst_ip, dst_scope, dst_pool, event.dst_port), \
                (event.src_ip, event.src_port)
        else:
            direction, local, remote = "out", (event.src_ip, src_scope, src_pool, event.src_port), \
                (event.dst_ip, event.dst_port)
        if not _public(remote[0]):
            # NAO descartar: flood com origem forjada usa justamente enderecos bogon/reservados.
            stats["remoto_nao_publico_mantido"] += 1
        # in: pacote ENTROU pelo uplink (input_if); out: pacote SAIU pelo uplink (output_if).
        # O Huawei exporta 0 no lado oposto (visto em producao), por isso nao usar input_if na saida.
        edge_if = event.input_if if direction == "in" else event.output_if
        if obs[direction] and edge_if not in obs[direction]:
            stats["filtrado_por_ifindex"] += 1
            continue
        # Opcional: em Huawei com coleta ingress/egress, rejeita a copia do lado oposto.
        # Sem opt-in, preserva o comportamento de exportadores antigos sem flowDirection.
        if source == "huawei" and cfg.get("strict_edge_direction", False):
            try:
                observed = int(raw.get("direction", -1))
            except (ValueError, TypeError):
                observed = -1
            if observed != (0 if direction == "in" else 1):
                stats["filtrado_por_direcao"] += 1
                continue
        local_ip, scope, pool, local_port = local
        resolve_key = None
        if scope == SCOPE_POOL and event.protocol in ("tcp", "udp") and local_port > 0:
            resolve_key = (local_ip, local_port, event.protocol, int(event.end // 5 * 5))
            wanted[resolve_key] = None
        pending.append((event, direction, local_ip, scope, pool, local_port, remote, resolve_key))
    if wanted and resolve is not None:
        keys = [list(k) for k in wanted]
        try:
            results = resolve(keys)
        except (OSError, ValueError) as exc:
            results = [LookupFailure("%s: %s" % (type(exc).__name__, str(exc)[:120]))] * len(keys)
        for index, key in enumerate(wanted):
            found = results[index] if index < len(results) else LookupFailure("resposta NAT incompleta")
            wanted[key] = found if isinstance(found, LookupFailure) else (found[0] if found else None)
    groups = {}
    for event, direction, local_ip, scope, pool, local_port, remote, resolve_key in pending:
        if scope == SCOPE_POOL:
            resolved = wanted.get(resolve_key) if resolve_key else None
            if isinstance(resolved, LookupFailure):
                # Falha de transporte nao pode ser contabilizada como "mapeamento inexistente".
                stats["nat_consulta_falhou"] += 1
                subscriber = ""
            else:
                subscriber = resolved or ""
                stats["nat_resolvido" if subscriber else "nat_nao_resolvido"] += 1
        else:
            subscriber = local_ip
        bucket = datetime.fromtimestamp(event.end, timezone.utc).replace(
            second=0, microsecond=0, tzinfo=None)
        remote_ip, remote_port = remote
        key = (source, bucket, direction, scope, local_ip, subscriber, remote_ip,
               event.protocol[:12], local_port if local_port in keep else 0,
               remote_port if remote_port in keep else 0, event.input_if, event.output_if)
        item = groups.setdefault(key, [pool, 0.0, 0.0, 0.0, 0.0, 0])
        item[1] += event.packets * mult
        item[2] += event.bytes * mult
        if event.protocol == "tcp" and event.tcp_flags == "S":
            item[3] += event.packets * mult
        if event.protocol in ("tcp", "udp") and (event.src_port == 0 or event.dst_port == 0):
            # Porta 0 real (ataque) ou fragmento nao inicial (sem cabecalho L4): os dois importam.
            item[4] += event.packets * mult
        item[5] += 1
    rows = [key[:4] + (v[0],) + key[4:] + (v[1], v[2], v[3], v[4], v[5]) for key, v in groups.items()]
    return rows, dict(stats)


def make_resolver(cfg):
    # Explicit per-server selection; preserve the existing A10 default.
    mode = os.environ.get("ORBYMON_NAT_LOOKUP", "a10")
    if mode == "off":
        return lambda keys: [None] * len(keys)
    if mode != "a10":
        raise ValueError("ORBYMON_NAT_LOOKUP must be a10 or off")
    state = {"warned": False}

    def resolve(keys):
        try:
            results = lookup_many(cfg["nat_socket"], keys)
        except (OSError, ValueError) as exc:
            results = [LookupFailure("%s: %s" % (type(exc).__name__, str(exc)[:120]))] * len(keys)
        failure = next((item for item in results if isinstance(item, LookupFailure)), None)
        if failure is not None and not state["warned"]:
            print("AVISO: consulta NAT indisponivel/incompleta (%s); lote preservado como falha de consulta, "
                  "nao como ausencia de mapeamento" % failure.reason,
                  file=sys.stderr, flush=True)
            state["warned"] = True
        return results
    return resolve


def pending_files(db, source, files):
    if not files:
        return []
    saved = {}
    with db.cursor() as cur:
        for n in range(0, len(files), 200):
            part = files[n:n + 200]
            cur.execute("SELECT file_name,file_size,file_mtime_ns FROM orby_flow_ingested_files "
                        "WHERE source=%s AND file_name IN (" + ",".join(["%s"] * len(part)) + ")",
                        (source,) + tuple(p.name for p in part))
            for name, size, mtime in cur.fetchall():
                saved[name] = (int(size), int(mtime))
    out = []
    for path in files:
        old = saved.get(path.name)
        if old is None:
            out.append(path)
        else:
            st = path.stat()
            if old != (st.st_size, st.st_mtime_ns):
                raise ValueError("Arquivo previamente processado mudou: " + path.name)
    return out


def save_file(db, source, path, st, rows, stats):
    with db.cursor() as cur:
        cur.execute("""INSERT IGNORE INTO orby_flow_ingested_files
(source,file_name,file_size,file_mtime_ns,flow_count,nat_resolved,nat_unresolved)
VALUES (%s,%s,%s,%s,%s,%s,%s)""", (source, path.name, st.st_size, st.st_mtime_ns,
                                   stats.get("fluxos", 0), stats.get("nat_resolvido", 0),
                                   stats.get("nat_nao_resolvido", 0) + stats.get("nat_consulta_falhou", 0)))
        if not cur.rowcount:
            db.rollback()
            return False
        # Chave primaria F4 nao inclui pool.
        # Preserva a ordem original dos agregados.
        ordered_rows = sorted(
            rows,
            key=lambda r: r[:4] + r[5:13]
        )
        for n in range(0, len(ordered_rows), 500):
            cur.executemany(
                INSERT_SQL,
                ordered_rows[n:n + 500]
            )
        if AGGREGATES["enabled"]:
            try:
                for name, items in aggregates(rows).items():
                    for n in range(0, len(items), 500):
                        cur.executemany(AGG_SQL[name], items[n:n + 500])
            except Exception as exc:              # tabelas ainda nao criadas: segue so com o detalhado
                if "orby_flow_" not in str(exc) or "doesn't exist" not in str(exc):
                    raise
                AGGREGATES["enabled"] = False
                print("AVISO: agregados dos dashboards desligados (rode scripts/setup-performance.sh)",
                      file=sys.stderr, flush=True)
        if f4_outbox.enabled(source):
            f4_outbox.stage(cur,source,path,st,rows)
    db.commit()
    return True


AGGREGATES = {"enabled": True}


def clickhouse_sink():
    """Gravacao opcional no ClickHouse (ORBYMON_CH_URL no ambiente); None quando desligado."""
    from .clickhouse import Sink
    return Sink.from_env()

B5 = "bucket_utc - INTERVAL MINUTE(bucket_utc) %% 5 MINUTE"
BACKFILL_SQL = (
    """INSERT INTO orby_flow_agg_minute (source,bucket_utc,direction,scope,protocol,edge_if,packets,bytes,syn_packets,
zero_port_packets,flows) SELECT source,bucket_utc,direction,scope,protocol,IF(direction='in',input_if,output_if),
SUM(packets),SUM(bytes),SUM(syn_packets),SUM(zero_port_packets),SUM(flows) FROM orby_flow_minute WHERE source=%s AND
bucket_utc>=%s AND bucket_utc<%s GROUP BY source,bucket_utc,direction,scope,protocol,IF(direction='in',input_if,output_if)
ON DUPLICATE KEY UPDATE packets=VALUES(packets),bytes=VALUES(bytes),syn_packets=VALUES(syn_packets),
zero_port_packets=VALUES(zero_port_packets),flows=VALUES(flows)""",
    """INSERT INTO orby_flow_ip_minute (source,bucket_utc,direction,scope,local_ip,subscriber_ip,pool,packets,bytes,flows,
remotes) SELECT source,bucket_utc,direction,scope,local_ip,subscriber_ip,MAX(pool),SUM(packets),SUM(bytes),SUM(flows),
COUNT(DISTINCT remote_ip) FROM orby_flow_minute WHERE source=%s AND bucket_utc>=%s AND bucket_utc<%s
GROUP BY source,bucket_utc,direction,scope,local_ip,subscriber_ip ON DUPLICATE KEY UPDATE pool=VALUES(pool),
packets=VALUES(packets),bytes=VALUES(bytes),flows=VALUES(flows),remotes=VALUES(remotes)""",
    """INSERT INTO orby_flow_port_5m (source,bucket_utc,direction,protocol,local_port,remote_port,packets,bytes,
zero_port_packets,flows) SELECT source,""" + B5 + """,direction,protocol,local_port,remote_port,SUM(packets),SUM(bytes),
SUM(zero_port_packets),SUM(flows) FROM orby_flow_minute WHERE source=%s AND bucket_utc>=%s AND bucket_utc<%s
GROUP BY source,""" + B5 + """,direction,protocol,local_port,remote_port ON DUPLICATE KEY UPDATE
packets=VALUES(packets),bytes=VALUES(bytes),zero_port_packets=VALUES(zero_port_packets),flows=VALUES(flows)""",
    """INSERT INTO orby_flow_remote_5m (source,bucket_utc,direction,protocol,remote_ip,packets,bytes,flows,locals)
SELECT source,""" + B5 + """,direction,protocol,remote_ip,SUM(packets),SUM(bytes),SUM(flows),COUNT(DISTINCT local_ip)
FROM orby_flow_minute WHERE source=%s AND bucket_utc>=%s AND bucket_utc<%s GROUP BY source,""" + B5 + """,direction,
protocol,remote_ip ON DUPLICATE KEY UPDATE packets=VALUES(packets),bytes=VALUES(bytes),flows=VALUES(flows),
locals=VALUES(locals)""")


def backfill(db, source, until, log=print, step_minutes=15, reconnect=None):
    """Preenche os agregados a partir do detalhado ja gravado (antes de `until`), em blocos de 15 min.
    Recalcula (nao soma): pode rodar de novo sem duplicar. Blocos multiplos de 5 min para nao cortar os 5m.
    Um bloco que falha (servidor ocupado) e tentado de novo uma vez e depois pulado; o resto continua."""
    with db.cursor() as cur:
        cur.execute("SELECT MIN(bucket_utc) FROM orby_flow_minute WHERE source=%s", (source,))
        first = cur.fetchone()[0]
    if first is None:
        return 0, 0
    t = first.replace(minute=first.minute - first.minute % 5, second=0, microsecond=0)
    until = until.replace(minute=until.minute - until.minute % 5, second=0, microsecond=0)
    done = skipped = 0
    while t < until:
        nxt = min(t + timedelta(minutes=step_minutes), until)
        for attempt in (1, 2):
            try:
                with db.cursor() as cur:
                    for sql in BACKFILL_SQL:
                        cur.execute(sql, (source, t, nxt))
                db.commit()
                done += 1
                break
            except Exception as exc:
                try:
                    db.rollback()
                except Exception:
                    pass
                if reconnect:
                    try:
                        db.close()
                    except Exception:
                        pass
                    db = reconnect()
                if attempt == 2:
                    skipped += 1
                    log("PULADO %s ate %s: %s" % (t, nxt, exc))
        if t.minute == 0 or nxt == until:
            log("agregados ate %s" % nxt)
        t = nxt
    if reconnect:                               # a conexao pode ter sido trocada: quem reconecta tambem fecha
        try:
            db.close()
        except Exception:
            pass
    return done, skipped


def prune(db, days, batch=5000):
    """Retencao do rollup e dos agregados NAT (eventos de ataque sao mantidos)."""
    with db.cursor() as cur:
        if AGGREGATES["enabled"]:
            for table, keep in AGG_RETENTION_DAYS.items():
                try:
                    cur.execute("DELETE FROM " + table + " WHERE bucket_utc < UTC_TIMESTAMP() - INTERVAL %s DAY "
                                "LIMIT %s", (keep, batch))
                except Exception as exc:
                    if is_connection_lost(exc):
                        raise
                    pass
        cur.execute("DELETE FROM orby_flow_minute WHERE bucket_utc < "
                    "UTC_TIMESTAMP() - INTERVAL %s DAY LIMIT %s", (days, batch))
        cur.execute("DELETE FROM orby_nat_user_minute WHERE bucket_utc < "
                    "UTC_TIMESTAMP() - INTERVAL %s DAY LIMIT %s", (days, batch))
        cur.execute("DELETE FROM orby_flow_ingested_files WHERE ingested_at < "
                    "UTC_TIMESTAMP() - INTERVAL %s DAY LIMIT %s", (days, batch))
    db.commit()


def recent_batch(pending,max_files,now):
    """Reserve recent slots without starving the oldest pending exports."""
    if max_files<2: return pending[:max_files]
    recent=[p for p in pending if now-p.stat().st_mtime<=600]
    first=recent[-min(8,max_files//2):]
    picked=set(first)
    return (first+[p for p in pending if p not in picked])[:max_files]


def run(cfg, *, max_files=40, max_age_hours=2, min_age=45, dry_run=False, folder=None,
        scopes=None, resolve=None, time_budget=140):
    source = cfg["source"]
    scopes = scopes or build_scopes(cfg)
    resolve = resolve or make_resolver(cfg)
    directory = folder if folder is not None else ROOT / source
    eligible = candidates(directory, time.time(), min_age, max_age_hours * 3600)
    db = None if dry_run or (not eligible and not f4_outbox.enabled(source)) else connection_from_env()
    imported = failed = 0
    sink = None if db is None else clickhouse_sink()
    if sink is not None:
        sent = sink.flush_spool()
        if sent:
            print("ClickHouse: %d lote(s) do spool reenviado(s)" % sent, flush=True)
    try:
        if db is not None and f4_outbox.enabled(source):
            f4_outbox.drain(db,source)
        pending = eligible if db is None else pending_files(db, source, eligible)
        paths = pending[:max_files] if dry_run else recent_batch(pending,max_files,time.time())
        started=time.monotonic()
        if pending:
            print("F4 fila mais_antigo=%s mais_recente=%s atraso_antigo_s=%d" %
                  (pending[0].name,pending[-1].name,max(0,time.time()-pending[0].stat().st_mtime)),flush=True)
        print("fonte=%s elegiveis=%d pendentes=%d lote=%d dry_run=%s" %
              (source, len(eligible), len(pending), len(paths), dry_run), flush=True)
        for path in paths:
            if time_budget and time.monotonic()-started>=time_budget:
                print("F4 orcamento de tempo atingido; restante para proximo ciclo",flush=True)
                break
            for attempt in (1, 2):
                try:
                    st, records, _ = decode_file(path, time.time())
                    rows, stats = aggregate(records, source, scopes, cfg, resolve)
                    if dry_run:
                        print("DRY-RUN %s %s linhas=%d" % (path.name, stats, len(rows)), flush=True)
                    else:
                        ok = save_file(db, source, path, st, rows, stats)
                        imported += int(ok)
                        if ok and sink is not None and not f4_outbox.enabled(source):      # depois do commit no MariaDB; falha vai para o spool
                            sink.write(sink.token(source, path.name, st.st_size, st.st_mtime_ns), rows)
                        print("%s %s %s" % ("IMPORTADO" if ok else "JA_IMPORTADO", path.name, stats),
                              flush=True)
                    break
                except Exception as exc:
                    if db:
                        try:
                            db.rollback()
                        except Exception:
                            pass
                    if db and attempt == 1 and is_connection_lost(exc):
                        try:
                            db = reconnect_db(db)
                            print("AVISO MariaDB desconectado; conexao refeita e arquivo sera repetido: %s" %
                                  path.name, file=sys.stderr, flush=True)
                            continue
                        except Exception as reconnect_exc:
                            exc = RuntimeError("%s; reconexao MariaDB falhou: %s" % (exc, reconnect_exc))
                    failed += 1
                    print("ERRO %s: %s" % (path.name, exc), file=sys.stderr, flush=True)
                    break
        if db is not None and f4_outbox.enabled(source):
            f4_outbox.drain(db,source)
        if db and not dry_run and os.environ.get("ORBYMON_EXTERNAL_RETENTION") != "1":
            prune(db, cfg["retention_days"])
    finally:
        if db:
            db.close()
    if failed:
        raise RuntimeError("%d arquivos falharam; verifique journalctl" % failed)
    return imported


def main(argv=None):
    ap = argparse.ArgumentParser(description="OrbyFlow F4: rollup bidirecional de fluxos")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--max-files", type=int, default=40)
    ap.add_argument("--max-age-hours", type=int, default=2)
    ap.add_argument("--min-age", type=int, default=45)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--time-budget",type=int,default=140,help="limite entre arquivos em segundos")
    ap.add_argument("--backfill-aggregates", action="store_true",
                    help="preenche as tabelas agregadas dos dashboards com o detalhado ja gravado e sai")
    args = ap.parse_args(argv)
    if args.backfill_aggregates:
        try:
            cfg = read_config(args.config)
            connect = lambda: connection_from_env(read_timeout=900)
            done, skipped = backfill(connect(), cfg["source"],
                                     datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=10),
                                     reconnect=connect)
            print("agregados preenchidos: %d bloco(s) de 15 min, %d pulado(s)" % (done, skipped))
            return 0
        except Exception as exc:
            print("FALHA backfill: %s" % exc, file=sys.stderr)
            return 1
    if min(args.max_files, args.max_age_hours, args.min_age, args.time_budget) < 1:
        ap.error("limites precisam ser positivos")
    try:
        run(read_config(args.config), max_files=args.max_files, max_age_hours=args.max_age_hours,
            min_age=args.min_age, dry_run=args.dry_run,time_budget=args.time_budget)
        return 0
    except Exception as exc:
        print("FALHA rollup F4: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
