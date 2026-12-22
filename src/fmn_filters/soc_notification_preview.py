"""Simulador SOMENTE LEITURA de elegibilidade e deduplicacao SOC.

NUNCA importa canal Telegram, nem insere em tabela ou habilita timer.
Um evento de fluxo F4 e um achado comportamental derivado do mesmo
NetStream nao provam ataque nem constituem sensores independentes.
"""
import argparse
import json
from datetime import datetime, timedelta

from .soc_priority import _strong_inbound_history

MAX_CURRENT = 100
MAX_PRIOR_PER_KEY = 25
MAX_F4_PER_KEY = 500


def _select(cur, sql, args=()):
    cur.execute("SET STATEMENT max_statement_time=3 FOR " + sql, args)
    return cur.fetchall()


def _detail(raw):
    try:
        data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        if not isinstance(data, dict):
            return None
        active = data["active_hours"]
        qualified = data["hourly_qualified"]
        low_volume = data["low_volume"]
        if (not isinstance(active, int) or isinstance(active, bool)
                or not isinstance(qualified, int) or isinstance(qualified, bool)
                or not isinstance(low_volume, bool)
                or not 0 <= active <= 6 or not 0 <= qualified <= 6):
            return None
        return dict(active_hours=active, qualified_hours=qualified,
                    low_volume=low_volume)
    except (ValueError, KeyError, TypeError):
        return None


def _item(row):
    proto, direction, kind, network, ip, port, peers, slices, records, detail = row
    obj = dict(protocol=str(proto), direction=str(direction), kind=str(kind),
               network=str(network), ip=str(ip), port=int(port),
               peers=int(peers), slices=int(slices), records=int(records))
    info = _detail(detail)
    if info is not None:
        obj.update(info)
    return obj


def _strong(item):
    if item.get("direction") != "in":
        return False
    if not all(k in item for k in ("active_hours", "qualified_hours", "low_volume")):
        return False
    key = dict(direction="in", protocol=item["protocol"], local_port=item["port"])
    correlation = dict(long_history=[
        dict(hours=6, state="complete", available=6, findings=[item])
    ])
    return _strong_inbound_history(key, correlation) is not None


def _has_f4(times, end):
    start = end - timedelta(hours=6)
    return any(start <= when < end for when in times)


def classify(item, now, f4_times=(), earlier=(), f4_complete=True, prior_complete=True):
    """Uma proposta, sem gravar estado de notificacao; novo = novo no historico."""
    result = dict(
        ip=item["ip"], protocol=item["protocol"], direction=item["direction"],
        port=item["port"], network=item["network"], kind=item["kind"],
        peers=item["peers"], slices=item["slices"], records=item["records"],
        active_hours=item.get("active_hours"),
        qualified_hours=item.get("qualified_hours"),
        low_volume=item.get("low_volume"),
        status="DESCARTADO", reason="",
    )
    if not _strong(item):
        result["reason"] = ("Saida CGNAT, persistencia fraca ou metadados insuficientes; "
                            "nao cria aviso automatico.")
        return result
    if not f4_complete:
        result["status"] = "DADOS_INCOMPLETOS"
        result["reason"] = "Consulta de ocorrencias F4 excedeu limite; nao inferir ausencia."
        return result
    if not prior_complete:
        result["status"] = "DADOS_INCOMPLETOS"
        result["reason"] = "Historico anterior excedeu limite; deduplicacao inconclusiva."
        return result

    # O F4 antigo permanece desligado por seguranca. Persistencia forte
    # sem F4 nao e silencio operacional: aparece para investigacao HUMANA,
    # mas NUNCA como proposta de Telegram. Dedup tambem nessa modalidade.
    has_f4 = _has_f4(f4_times, now)
    for at, prior in earlier:
        if not _strong(prior):
            continue
        if has_f4 and _has_f4(f4_times, at):
            result["status"] = "REPETIDO_NA_SIMULACAO"
            result["reason"] = ("Mesma identidade de alvo/porta com F4 e persistencia 6h "
                                "ja qualificados no historico observado; suprimir repeticao.")
            return result
        if not has_f4:
            result["status"] = "REVISAO_MANUAL_REPETIDA"
            result["reason"] = ("Persistencia forte ja observada no historico de 24h "
                                "para o mesmo alvo/servico; sem F4 correspondente. "
                                "Nenhum Telegram proposto.")
            return result
    if not has_f4:
        result["status"] = "REVISAO_MANUAL_PRIORITARIA"
        result["reason"] = ("Persistencia distribuida forte 6h, mas sem evento F4 exato. "
                            "Amostra para auditar cobertura, classificacao e repeticao "
                            "dos detectores; nao enviar Telegram.")
        return result
    result["status"] = "NOVO_NA_SIMULACAO"
    result["reason"] = ("Persistencia distribuida forte 6h e ocorrencia F4 exata. "
                        "Somente proposta de revisao humana; nao comprova ataque.")
    return result


def _fetch_items(cur, bucket, limit=MAX_CURRENT):
    rows = _select(
        cur, "SELECT protocol,direction,kind,network,ip,port,peers,slices,records,detail "
             "FROM orby_behavior_long_findings WHERE horizon=6 AND bucket_end=%s "
             "ORDER BY records DESC LIMIT %s", (bucket, limit + 1)
    )
    if len(rows) > limit:
        raise RuntimeError("Mais de %d candidatos; nenhum resultado parcial." % limit)
    return [_item(r) for r in rows]


def _fetch_history(cur, item, bucket):
    rows = _select(
        cur, "SELECT bucket_end,protocol,direction,kind,network,ip,port,peers,slices,records,detail "
             "FROM orby_behavior_long_findings WHERE horizon=6 AND "
             "bucket_end>=%s AND bucket_end<%s "
             "AND protocol=%s AND direction=%s AND kind=%s AND network=%s "
             "AND ip=%s AND port=%s ORDER BY bucket_end DESC LIMIT %s",
        (bucket - timedelta(hours=24), bucket, item["protocol"], item["direction"],
         item["kind"], item["network"], item["ip"], item["port"], MAX_PRIOR_PER_KEY + 1),
    )
    complete = len(rows) <= MAX_PRIOR_PER_KEY
    return [(row[0], _item(row[1:])) for row in rows[:MAX_PRIOR_PER_KEY]], complete


def _fetch_f4(cur, item, bucket):
    rows = _select(
        cur, "SELECT event_time FROM orby_attack_events "
             "WHERE detection IN ('flow','filter') AND direction='in' "
             "AND protocol=%s AND local_ip=%s AND local_port=%s "
             "AND event_time>=%s AND event_time<%s "
             "ORDER BY event_time DESC LIMIT %s",
        (item["protocol"], item["ip"], item["port"],
         bucket - timedelta(hours=30), bucket, MAX_F4_PER_KEY + 1),
    )
    return [row[0] for row in rows[:MAX_F4_PER_KEY]], len(rows) <= MAX_F4_PER_KEY


def preview(cur, bucket=None):
    if bucket is None:
        latest = _select(
            cur, "SELECT bucket_end FROM orby_behavior_long_windows "
                 "WHERE horizon=6 AND state='complete' "
                 "ORDER BY bucket_end DESC LIMIT 1",
        )
        if not latest:
            raise RuntimeError("Sem janela 6h completa para simular.")
        bucket = latest[0][0]
    state = _select(
        cur, "SELECT state,available FROM orby_behavior_long_windows "
             "WHERE horizon=6 AND bucket_end=%s LIMIT 1", (bucket,),
    )
    if not state or state[0][0] != "complete" or int(state[0][1]) != 6:
        raise RuntimeError("Janela solicitada nao esta complete 6/6.")
    out = []
    for item in _fetch_items(cur, bucket):
        if _strong(item):
            prior, prior_complete = _fetch_history(cur, item, bucket)
            f4, f4_complete = _fetch_f4(cur, item, bucket)
            out.append(classify(item, bucket, f4, prior, f4_complete, prior_complete))
        else:
            out.append(classify(item, bucket))
    return bucket, out


def main():
    from .mysql_sink import connection_from_env

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--utc-end", default=None,
                        help="Fim de janela exato, ex. 2026-12-22T14:00:00 (UTC)")
    parser.add_argument("--json", action="store_true", help="Saida JSON para revisao")
    parser.add_argument("--sync-cases", action="store_true",
                        help="Registra casos elegiveis no MariaDB em transacao (SEM Telegram)")
    args = parser.parse_args()
    bucket = None
    if args.utc_end:
        try:
            bucket = datetime.strptime(args.utc_end, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            parser.error("--utc-end requer YYYY-MM-DDTHH:MM:SS em UTC")
        if bucket.minute or bucket.second or bucket.microsecond:
            parser.error("--utc-end precisa ser uma hora cheia UTC")
    db = connection_from_env(read_timeout=15)
    sync_result = None
    try:
        with db.cursor() as cur:
            end, results = preview(cur, bucket)
        if args.sync_cases:
            from .soc_case_store import sync
            sync_result = sync(db, end, results)
        else:
            db.rollback()
    finally:
        db.close()
    if args.json:
        print(json.dumps(dict(bucket_end_utc=end.isoformat(),
                              dry_run=not args.sync_cases, alerts_sent=0,
                              case_sync=sync_result, proposals=results),
                         ensure_ascii=False))
    else:
        print("SOC %s | UTC fim=%s | avisos_enviados=0" %
              ("REGISTRO EXPLICITO DE CASOS" if args.sync_cases
               else "SIMULACAO SOMENTE LEITURA", end))
        if sync_result is not None:
            print("Casos vistos=%s novos=%s observacoes_inseridas=%s "
                  "ignorados=%s; nenhuma notificacao enviada." %
                  (sync_result["cases_seen"], sync_result["cases_created"],
                   sync_result["observations_added"], sync_result["skipped"]))
        print("NOVO = proposta F4 na simulacao; REVISAO_MANUAL = comportamento "
              "forte sem F4 (nenhum aviso proposto). Historico nao comprova ataque.")
        for r in results:
            print("%-23s %-3s/%-5s %-23s origens=%-4s horas=%s "
                  "motivo=%s" % (r["ip"], r["protocol"], r["port"], r["status"],
                                  r["peers"], r["qualified_hours"], r["reason"]))
        if not results:
            print("Sem candidatos 6h na janela concluida. Nao prova ausencia de ataque.")


if __name__ == "__main__":
    main()
