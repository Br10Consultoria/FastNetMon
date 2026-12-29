"""Primeira rodada do piloto. Apenas amostras e estado inicial, em uma única transação."""
from collections import Counter
from ipaddress import ip_address
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys

from fmn_filters import bidir_config, filter_rules as filters, nfdump_compat as nf, mysql_sink

MINUTES = 5
RULE_COUNT = 18
READER = "/usr/local/bin/nfdump"
COMPARISON = "/opt/nfdump-1.8.1/bin/nfdump"


class Stop(Exception):
    pass


def fresh_rules(cur, lock=False):
    if lock:
        cur.execute("SELECT id FROM orby_filter_rules WHERE enabled=1 LOCK IN SHARE MODE")
        cur.fetchall()
    rules = filters.load_rules(cur)
    if len(rules) != RULE_COUNT:
        raise Stop("Quantidade de regras diferente das 18 esperadas.")
    cur.execute("""SELECT
        EXISTS(SELECT 1 FROM orby_filter_rule_state s JOIN orby_filter_rules r ON r.id=s.rule_id WHERE r.enabled=1),
        EXISTS(SELECT 1 FROM orby_filter_rule_samples s JOIN orby_filter_rules r ON r.id=s.rule_id WHERE r.enabled=1),
        EXISTS(SELECT 1 FROM orby_filter_incidents WHERE status<>'resolved')""")
    if any(cur.fetchone()):
        raise Stop("Estado, histórico ou incidente já existente. Preservado. Não repetir a carga inicial.")
    cur.execute("""SELECT COUNT(*) FROM orby_health WHERE check_key='filter_rules' AND status='unknown'
                   AND updated_at BETWEEN UTC_TIMESTAMP()-INTERVAL 5 MINUTE AND UTC_TIMESTAMP()""")
    if cur.fetchone()[0] != 1:
        raise Stop("Saúde ainda não confirmou o timer desabilitado.")
    return rules


def capture(folder, end, minutes=MINUTES):
    start = end - timedelta(minutes=minutes)
    files = filters.minute_files(folder, start, end + timedelta(seconds=filters.SETTLE))
    expected = [start + timedelta(minutes=i) for i in range(minutes)]
    if list(files) != expected or any(len(pair) != 2 for pair in files.values()):
        raise Stop("Cobertura incompleta. Esperados dois arquivos de 30 s por minuto.")
    names = [name for pair in files.values() for name in pair]
    if names != sorted(names) or any((folder / name).is_symlink() for name in names):
        raise Stop("Sequência de arquivos inesperada.")
    return files, [nf.reader_identity(folder / name) for name in names], nf.reader_identity(READER)


def evaluate(cfg, profile, folder, rules, end):
    table = filters.fq.macros(cfg, profile)
    before = capture(folder, end)
    batch = {}
    for rule in rules:
        rid, definition = rule["id"], rule["definition"]
        points = filters.simulate(folder, rule["expr"], definition, table, end, MINUTES,
                                  direction=rule["direction"], cfg=cfg, available_minutes=before[0])
        if [p["t"] for p in points] != list(before[0]):
            raise Stop(f"Regra {rid} incompleta.")
        # Nenhuma transição parcial ou incidente omitido ao entregar a próxima janela ao serviço.
        if any(p["matched"] for p in points):
            print_points(rule, points, {})
            raise Stop(f"Regra {rid} atingiu condição. Revisar no fluxo normal, sem gravar o lote.")
        batch[rid] = points
    if capture(folder, end) != before or not any(p["flows"] for rows in batch.values() for p in rows):
        raise Stop("Arquivos ou leitor mudaram, ou não houve medição positiva.")
    return batch


def record(db, rules, batch):
    """Só INSERT. Conflitos e falhas revertem a rodada, sem limpeza de dados anteriores."""
    try:
        with db.cursor() as cur:
            cur.execute("SET SESSION innodb_lock_wait_timeout=5")
            cur.execute("START TRANSACTION")
            if fresh_rules(cur, lock=True) != rules or set(batch) != {rule["id"] for rule in rules}:
                raise Stop("Regras alteradas durante a medição.")
            for rid, points in batch.items():
                if len(points) != MINUTES or any(p["matched"] for p in points):
                    raise Stop("Lote incompleto ou com condição atingida.")
                cur.executemany("""INSERT INTO orby_filter_rule_samples
                    (rule_id,bucket_utc,bps,pps,flows,bpp,matched,threshold,top_key)
                    VALUES (%s,%s,%s,%s,%s,%s,0,%s,%s)""",
                    [(rid, p["t"], p["bps"], p["pps"], p["flows"], p["bpp"], p["limit"], p["key"][:64])
                     for p in points])
                last = points[-1]
                cur.execute("""INSERT INTO orby_filter_rule_state
                    (rule_id,last_bucket,streak,status,last_bps,last_pps,last_flows,last_error)
                    VALUES (%s,%s,0,'normal',%s,%s,%s,'')""",
                    (rid, last["t"], last["bps"], last["pps"], last["flows"]))
        db.commit()
    except BaseException:
        db.rollback()
        raise


def candidates(start, finish):
    if not 0 <= finish - start <= 140:
        raise Stop("Intervalo de execução inválido.")
    # O banco escolheu o minuto entre o início e a saída do processo, com recuo de dois minutos.
    # A verificação do relógio admite até dois segundos de diferença.
    return [datetime.fromtimestamp(t * 60, timezone.utc).replace(tzinfo=None) - timedelta(minutes=2)
            for t in range((start - 2) // 60, (finish + 2) // 60 + 1)]


def print_points(rule, points, aliases):
    definition = rule["definition"]
    metric = definition["conditions"][0]["metric"]
    streak = longest = 0
    for point in points:
        key = point["key"]
        label = aliases.setdefault(key, len(aliases) + 1) if key else "-"
        streak = streak + 1 if point["matched"] else 0
        longest = max(longest, streak)
        value = filters.metric_value(point, metric)
        print(f"  {point['t']:%H:%M} {metric}={value:.3f} fluxos={point['flows']:.0f} "
              f"grupo={label} casou={int(point['matched'])}")
    print(f"  Maior sequência={longest}/{definition['consecutive']}, "
          f"atingiria a sequência de abertura={'sim' if any(p['opens'] for p in points) else 'não'}.")


def telnet_records(folder, files, expanded, points):
    """Só os minutos acima do limite. Confronta os registros com o ranking do detector."""
    records = Counter()
    for point in points:
        if not point["matched"]:
            continue
        src = ip_address(point["key"])
        pair = files[point["t"]]
        if not 0 < point["flows"] <= 5000:
            raise Stop("Quantidade fora do limite da revisão detalhada.")
        raw = filters.fq._run(["-R", f"{folder}/{pair[0]}:{pair[-1]}", "-o",
                               "csv:%ts,%sa,%da,%dp,%ipkt", "-c", "5001",
                               f"({expanded}) and src ip {src}"], 10)
        rows, _ = filters.fq._csv_blocks(raw)
        packets = 0
        for row in rows:
            port, count = int(row["dp"]), int(row["ipkt"])
            if ip_address(row["sa"]) != src or port not in (23, 2323) or count <= 0:
                raise Stop("Registro incompatível com a regra Telnet.")
            packets += count
            records[point["t"], src, ip_address(row["da"]), port, count] += 1
        if len(rows) != point["flows"] or packets / 60 != point["pps"]:
            raise Stop("Detalhamento não reproduz os fluxos e pacotes do ranking.")
    return records


def print_telnet(records, aliases):
    for key, group in aliases.items():
        src = ip_address(key)
        ports, destinations = Counter(), Counter()
        minutes = set()
        for (minute, origin, dst, port, _), n in records.items():
            if origin == src:
                minutes.add(minute)
                ports[port] += n
                destinations[dst] += n
        if destinations:
            print(f"  Grupo {group} IPv{src.version}, somente minutos acima do limite={len(minutes)}, "
                  f"fluxos porta 23={ports[23]}, porta 2323={ports[2323]}, "
                  f"destinos distintos={len(destinations)}, máximo de fluxos por destino={max(destinations.values())}.")


def relative_points(rule, cfg, table, folder, files, targets, days):
    d = rule["definition"]
    expanded = filters.edge_filter(filters.fq.expand(rule["expr"], table), rule["direction"], cfg)
    samples = {}
    for minute, pair in sorted(files.items()):
        sample = filters.measure(folder, pair, expanded, per=d.get("per", "total"),
                                 metric=d["conditions"][0]["metric"])
        samples[minute] = dict(sample, t=minute)
    decisions = []
    relative = [c for c in d["conditions"] if c["op"] in filters.AVG_OPS + filters.USUAL_OPS]
    for minute in targets:
        history = [v for t, v in samples.items() if minute - timedelta(minutes=15) <= t < minute]
        usual = [v for t, v in samples.items() if any(
            abs(t - (minute - timedelta(days=k))) <= filters.USUAL_SPAN for k in range(1, days + 1))]
        bounds = [filters._bound(c, history, usual, minute) for c in relative]
        decisions.append((bounds, filters.check(d, samples[minute], history, usual, minute)))
    return samples, decisions


def review_relative(rules, cfg, table, folder, end, finish, before, other):
    print("Referências reconstruídas dos arquivos com o perfil atual. Sem escrita no banco.")
    pending = []
    checked = 0
    for rule in rules:
        rid, d = rule["id"], rule["definition"]
        avg = max([c["window"] for c in d["conditions"] if c["op"] in filters.AVG_OPS] or [0])
        days = filters.usual_days(d)
        if not (avg or days):
            continue
        if avg > 15 or days > 7:
            raise Stop(f"Regra {rid} fora do orçamento do piloto.")
        filters.validate(rule["name"], rule["expr"], d, rule["severity"], rule["direction"], table)
        spans = [(end, MINUTES + avg)]
        for k in range(1, days + 1):
            last = end - timedelta(days=k) + filters.USUAL_SPAN
            width = MINUTES + 2 * int(filters.USUAL_SPAN.total_seconds() // 60)
            available = filters.minute_files(folder, last - timedelta(minutes=width),
                                             last + timedelta(seconds=filters.SETTLE))
            if len(available) != width or any(len(pair) != 2 for pair in available.values()):
                print(f"Regra {rid} dia -{k} sem cobertura completa, excluído da reconstrução.")
                continue
            spans.append((last, width))
        captures = [capture(folder, t, n) for t, n in spans]
        if any(identity[-1] >= (finish + 1) * 10**9 for _, ids, _ in captures for identity in ids):
            raise Stop(f"Regra {rid} com arquivos alterados após a rodada.")
        files = {t: pair for group, _, _ in captures for t, pair in group.items()}
        results = []
        try:
            for binary in (READER, COMPARISON):
                filters.fq.NFDUMP = binary
                results.append(relative_points(rule, cfg, table, folder, files, before[0], days))
        finally:
            filters.fq.NFDUMP = READER
        if captures != [capture(folder, t, n) for t, n in spans]:
            raise Stop(f"Arquivos da regra {rid} mudaram durante a leitura.")
        if results[0] != results[1]:
            raise Stop(f"Divergência na regra {rid}.")
        decisions = results[0][1]
        ready = sum(all(b is not None for b in bounds) for bounds, _ in decisions)
        checked += 1
        context = (f"média prévia={avg} min, " if avg else "")
        if days:
            context += f"janelas diárias completas={len(spans)-1}/{days}, "
        print(f"Regra {rid} equivalente, {context}"
              f"limites disponíveis={ready}/{MINUTES}, minutos com condição={sum(v for _, v in decisions)}.")
        if ready != MINUTES or len(spans) - 1 < days:
            pending.append(rid)
    if capture(folder, end) != before or nf.reader_identity(COMPARISON) != other:
        raise Stop("Arquivos ou leitores mudaram. Descarte a comparação.")
    if pending or not checked:
        raise Stop(f"Validação parcial. Regras com referências incompletas={pending}.")
    print(f"Comparação concluída para {checked} regras relativas.")


def review_all(db, cfg, profile, folder, start, finish, relative=False):
    ends = candidates(start, finish)
    if len(ends) != 1:
        raise Stop("Janela ambígua. Preserve a referência da rodada anterior.")
    end = ends[0]
    with db.cursor() as cur:
        rules = filters.load_rules(cur)
        cur.execute("SELECT COUNT(*) FROM orby_filter_rules WHERE enabled=1 AND "
                    "(updated_at IS NULL OR UNIX_TIMESTAMP(updated_at)>=%s)", (start - 2,))
        if len(rules) != RULE_COUNT or cur.fetchone()[0]:
            raise Stop("Quantidade ou versão das regras incompatível com a rodada.")
    db.rollback()
    table = filters.fq.macros(cfg, profile)
    before = capture(folder, end)
    if any(identity[-1] >= (finish + 1) * 10**9 for identity in before[1]):
        raise Stop("Metadados dos arquivos alterados após a rodada.")
    if nf.version(COMPARISON) != (1, 8, 1):
        raise Stop("Leitor de comparação diferente de 1.8.1.")
    other = nf.reader_identity(COMPARISON)
    print(f"Janela estimada UTC {end - timedelta(minutes=MINUTES)} até {end} (exclusivo).")
    if relative:
        return review_relative(rules, cfg, table, folder, end, finish, before, other)
    print("Simulação sem histórico anterior. Aberturas teóricas, sem gravar.")
    equal = active = openings = 0
    for rule in rules:
        rid, d = rule["id"], rule["definition"]
        filters.validate(rule["name"], rule["expr"], d, rule["severity"], rule["direction"], table)
        results = []
        try:
            for binary in (READER, COMPARISON):
                filters.fq.NFDUMP = binary
                points = filters.simulate(folder, rule["expr"], d, table, end, MINUTES,
                                          direction=rule["direction"], cfg=cfg, available_minutes=before[0])
                if [p["t"] for p in points] != list(before[0]):
                    raise Stop(f"Regra {rid} incompleta.")
                results.append(points)
        finally:
            filters.fq.NFDUMP = READER
        old, new = results
        if old != new:
            print(f"Regra {rid} DIVERGÊNCIA em", *(a["t"].strftime("%H:%M")
                                                  for a, b in zip(old, new) if a != b))
            continue
        equal += 1
        count = sum(p["flows"] > 0 for p in old)
        active += int(count > 0)
        opens = [p["t"].strftime("%H:%M") for p in old if p["opens"]]
        openings += len(opens)
        relative = [c for c in d["conditions"] if c["op"] in filters.AVG_OPS or c["op"] in filters.USUAL_OPS]
        missing = sum(filters._bound(c, old[:i], None, p["t"]) is None
                      for i, p in enumerate(old) for c in relative)
        print(f"Regra {rid} equivalente, minutos com fluxo={count}, condição={sum(p['matched'] for p in old)}, "
              f"abertura UTC={','.join(opens) or '-'}, limites relativos indisponíveis={missing}.")
    if capture(folder, end) != before or nf.reader_identity(COMPARISON) != other:
        raise Stop("Arquivos ou leitores mudaram. Descarte a comparação.")
    print(f"Equivalentes={equal}/{RULE_COUNT}, com fluxo entre equivalentes={active}, aberturas simuladas={openings}.")
    if equal != RULE_COUNT or not active:
        raise Stop("Comparação inconclusiva.")


def review(db, cfg, profile, folder, rid, start, finish):
    if rid is None:
        return review_all(db, cfg, profile, folder, start, finish)
    with db.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM orby_filter_rule_samples WHERE rule_id=%s", (rid,))
        samples = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM orby_filter_rule_state WHERE rule_id=%s", (rid,))
        states = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM orby_filter_incidents WHERE rule_id=%s", (rid,))
        incidents = cur.fetchone()[0]
        print(f"Regra {rid}: amostras={samples}, estados={states}, incidentes={incidents}.")
        rule = next((r for r in filters.load_rules(cur) if r["id"] == rid), None)
        if not rule:
            raise Stop("Regra ausente ou desligada. Não é possível reproduzir o perfil inicial.")
        cur.execute("SELECT UNIX_TIMESTAMP(updated_at) FROM orby_filter_rules WHERE id=%s", (rid,))
        changed = cur.fetchone()[0]
    db.rollback()
    if changed is None or changed >= start - 2:
        raise Stop("A regra pode ter mudado desde a rodada. Comparação inconclusiva.")
    table = filters.fq.macros(cfg, profile)
    d = rule["definition"]
    filters.validate(rule["name"], rule["expr"], d, rule["severity"], rule["direction"], table)
    if d.get("per", "total") not in filters.PER:
        raise Stop("Agregação desconhecida.")
    telnet = (rule["expr"].strip().lower() ==
              "@src_rede and proto tcp and dst port in [23 2323] and flags s and not flags a")
    print(f"Expressão padrão Telnet/IoT={'sim' if telnet else 'não'}, sentido={rule['direction']}, "
          f"agregação={d.get('per', 'total')}, consecutivos={int(d['consecutive'])}.")
    for c in d["conditions"]:
        print(f"  {c['metric']} {c['op']} {float(c['value']):g}")
    print("Simulação inicial sem histórico. Grupos numéricos temporários, sem endereços.")
    alt = COMPARISON
    if nf.version(alt) != (1, 8, 1):
        raise Stop("Leitor de comparação diferente de 1.8.1.")
    other_id = nf.reader_identity(alt)
    aliases = {}
    hits = 0
    differences = 0
    incomplete = 0
    ends = candidates(start, finish)
    print(f"Reconstrução estimada em UTC, {len(ends)} janela(s) possível(is). Fim exclusivo.")
    for end in ends:
        print(f"Janela {end - timedelta(minutes=MINUTES)} até {end}")
        try:
            before = capture(folder, end)
        except Stop:
            print("  Cobertura incompleta ou sequência de arquivos inesperada.")
            incomplete += 1
            continue
        if any(identity[-1] >= (finish + 1) * 10**9 for identity in before[1]):
            print("  Metadados dos arquivos alterados após a rodada.")
            incomplete += 1
            continue
        results = []
        details = []
        detailed = (telnet and rule["direction"] == "out" and d.get("per") == "srcip"
                    and d["conditions"][0]["metric"] == "pps")
        try:
            for binary in (READER, alt):
                filters.fq.NFDUMP = binary
                points = filters.simulate(folder, rule["expr"], d, table, end, MINUTES,
                                          direction=rule["direction"], cfg=cfg, available_minutes=before[0])
                if [p["t"] for p in points] != list(before[0]):
                    raise Stop("Medição parcial. Comparação inconclusiva.")
                results.append(points)
                if detailed:
                    expanded = filters.edge_filter(filters.fq.expand(rule["expr"], table), "out", cfg)
                    details.append(telnet_records(folder, before[0], expanded, points))
        finally:
            filters.fq.NFDUMP = READER
        if capture(folder, end) != before or nf.reader_identity(alt) != other_id:
            raise Stop("Arquivos ou leitores mudaram durante a comparação.")
        old, new = results
        hits += int(any(p["matched"] for p in old))
        print("  1.7.11 e 1.8.1 equivalentes." if old == new else "  DIVERGÊNCIA. Valores de 1.7.11:")
        print_points(rule, old, aliases)
        if detailed and old == new and details[0]:
            if details[0] != details[1]:
                print("  DIVERGÊNCIA nos registros de destino, porta ou pacotes.")
                differences += 1
            else:
                print("  Detalhe Telnet equivalente nos dois leitores.")
                print_telnet(details[0], aliases)
        if old != new:
            differences += 1
            print("  Valores de 1.8.1:")
            print_points(rule, new, aliases)
    print(f"Janelas com condição no leitor de produção={hits}, incompletas={incomplete}, divergentes={differences}.")
    if differences or incomplete or not hits:
        raise Stop("Revisão inconclusiva. Preservar a instalação e o histórico.")
    print("Revisão sem escrita. A sequência é por regra e pode incluir grupos diferentes.")


def main():
    os.environ.pop("ORBYMON_QUERY_CACHE_DIR", None)
    os.environ.pop("ORBYMON_QUERY_SLOTS_DIR", None)
    if (os.geteuid() == 0 or os.environ.get("ORBYMON_DB_HOST") != "127.0.0.1"
            or os.environ.get("ORBYMON_DB_PORT", "3306") != "3306"
            or os.environ.get("ORBYMON_DB_NAME") != "orbymon"
            or os.environ.get("ORBYMON_DB_USER") != "orbymon_writer"):
        raise Stop("Conta ou banco fora do perfil do piloto.")
    if nf.version(READER) != (1, 7, 11):
        raise Stop("Leitor de produção diferente do 1.7.11.")
    filters.fq.NFDUMP = READER
    cfg = bidir_config.read_config("/etc/orbymon/bidir.json")
    if cfg["source"] != "huawei":
        raise Stop("Fonte diferente do piloto.")
    with mysql_sink.connection_from_env() as db:
        with db.cursor() as cur:
            cur.execute("START TRANSACTION READ ONLY")
            cur.execute("SELECT CURRENT_USER(),UTC_TIMESTAMP()")
            user, now = cur.fetchone()
            if user != "orbymon_writer@127.0.0.1":
                raise Stop("Identidade SQL inesperada.")
            if ((len(sys.argv) == 6 and sys.argv[2] == "--review-rule") or
                    (len(sys.argv) == 5 and sys.argv[2] in ("--review-all", "--review-relative"))):
                if abs((datetime.now(timezone.utc).replace(tzinfo=None) - now).total_seconds()) > 2:
                    raise Stop("Relógio do banco divergente.")
                start, finish = map(int, sys.argv[-2:])
                rid = int(sys.argv[3]) if sys.argv[2] == "--review-rule" else None
                for path in (Path("/etc/orbymon/bidir.json"), Path(cfg["cgnat_profile_path"])):
                    if path.stat().st_ctime >= start - 2:
                        raise Stop("Configuração local possivelmente alterada desde a rodada.")
                if sys.argv[2] == "--review-relative":
                    return review_all(db, cfg, bidir_config.load_profile(cfg), Path("/var/lib/orbymon/flows/huawei"),
                                      start, finish, relative=True)
                return review(db, cfg, bidir_config.load_profile(cfg), Path("/var/lib/orbymon/flows/huawei"),
                              rid, start, finish)
            if sys.argv[2:] != ["--first-cycle"]:
                raise Stop("Modo de execução inválido.")
            rules = fresh_rules(cur)
        db.rollback()
        end = now.replace(second=0, microsecond=0) - timedelta(minutes=2)
        print(f"Janela inicial UTC {end - timedelta(minutes=MINUTES)} até {end} (exclusivo).", flush=True)
        batch = evaluate(cfg, bidir_config.load_profile(cfg), Path("/var/lib/orbymon/flows/huawei"), rules, end)
        if abs((datetime.now(timezone.utc).replace(tzinfo=None) - now).total_seconds()) > 90:
            raise Stop("Relógios divergentes ou medição lenta.")
        print(f"Até {end} UTC (exclusivo). {len(batch)} regras, {MINUTES} minutos, leitor 1.7.11.")
        record(db, rules, batch)
    print("Transação confirmada. Sem envio, incidente, mitigação ou alteração de timer.")


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit(str(exc))
    except Exception as exc:
        code = exc.args[0] if exc.args and isinstance(exc.args[0], int) else "-"
        sys.exit(f"Falha na rodada ({type(exc).__name__}, código {code}). Confira o banco antes de repetir.")
