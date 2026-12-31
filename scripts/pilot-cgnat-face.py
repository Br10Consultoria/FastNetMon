"""Prévia Huawei/A10 do piloto. Executar por stdin como orbymon, com python -IB."""
import argparse
from collections import Counter
from random import Random
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    if os.geteuid() == 0:
        sys.exit("Execute com o usuário orbymon.")
    sys.path.insert(0, "/opt/orbymon/src")

from fmn_filters import bidir_config, cgnat_live as live, cgnat_outbound as c

FACE = dict(index=16, side="input_if", face=1, role="post_nat", name="GigabitEthernet0/1/10")


def check_a10(samples, resolve):
    """Compara o instante de fim com o arredondamento usado pelo F4."""
    keys = {}
    pairs = []
    for proto, group in samples.items():
        for key in sorted(set(group)):
            rounded = (*key[:3], int(key[3] // 5 * 5))
            keys[key] = keys[rounded] = None
            pairs.append((proto, key, rounded))
    if not keys:
        return 2
    answers = resolve(list(keys))
    if len(answers) != len(keys):
        raise ValueError("Resposta incompleta")
    for key, item in zip(keys, answers):
        if item is None:
            continue
        if isinstance(item, (list, tuple)) and len(item)==2 and isinstance(item[0], str) and type(item[1]) is int and 1 <= item[1] <= 65535:
            keys[key] = (ip_address(item[0]), item[1])
        else:
            keys[key] = False
    summary = {proto: Counter() for proto in samples}
    for proto, key, rounded in pairs:
        a, b = keys[key], keys[rounded]
        if a is False or b is False:
            status = "falha"
        elif a is None or b is None:
            status = "sem_mapa" if a == b else "somente_f4" if a is None else "somente_exato"
        else:
            status = "igual" if a == b else "diferente"
        summary[proto][status] += 1
    print("A10 local • fim exato e F4 em blocos de 5s • consultas únicas", len(keys))
    pending = False
    for proto, counts in summary.items():
        print(proto.upper(), "amostra", len(set(samples[proto])),
              *(f"{k}={counts[k]}" for k in ("igual","sem_mapa","somente_exato","somente_f4","diferente","falha")))
        if not counts["igual"] or any(counts[k] for k in ("somente_exato","somente_f4","diferente","falha")):
            pending = True
    print("Consulta com tolerância temporal. Revisar ausências e divergências antes de atribuir um fluxo.")
    return 2 if pending else 0


def review_end(value, latest):
    end = datetime.strptime(value, "%Y-%m-%dT%H:%MZ")
    if not latest-timedelta(hours=48) < end <= latest:
        raise ValueError("janela fora das últimas 48 horas")
    return end


def describe(report):
    """Somente indicadores do motor e contagens. Nunca imprimir rank ou evidências brutas."""
    findings = [f for f in report["rank"] if f["signals"]]
    print("Grupos sinalizados disponíveis", len(findings), "de", report["signals"])
    for number, f in enumerate(findings, 1):
        print("Grupo", number, f["protocol"], f["severity"], f["classification"])
        print("  Critérios", " | ".join(f["signals"]))
        print("  Indicadores fortes", ", ".join(f["strong_indicators"]) or "nenhum")
        print("  Pico Mbps", f["peak"]["mbps"], "em UTC", f["peak"]["at"])
        print("  Pico PPS", f["peak_pps"]["pps"], "em UTC", f["peak_pps"]["at"],
              "bytes/pacote nesse minuto", f["peak_pps"]["bytes_per_packet"])
        print("  Registros", f["records"], "destinos", f["destinations"],
              "portas de destino", f["ports"])
        print("  Máximo de destinos na mesma porta", f["horizontal"]["count"],
              "porta", f["horizontal"]["port"], "máximo de portas por destino", f["vertical"]["count"])
    print("Resultado por IP público e protocolo. Sem identificação de assinantes.")
    return 0 if findings and len(findings) == report["signals"] else 2


def preview(cfg, end, folder, decoder, now=None, resolve=None, review=False):
    if review and resolve is not None:
        raise ValueError("Revisão histórica não consulta o receptor NAT")
    pools_only = review or resolve is not None
    begin = end - timedelta(minutes=c.WINDOW)
    pools = [ip_network(x) for x in cfg["cgnat_pools"]]
    origins, minutes, outputs = set(), set(), Counter()
    with_port = transport = interface_count = 0
    samples = {"tcp": [], "udp": []}
    random = Random(16)
    seen = Counter()

    def counted(path, stamp, **kwargs):
        nonlocal with_port, transport, interface_count
        before, records, total = decoder(path, stamp, **kwargs)
        selected = []
        for raw in records:
            event = live.extract(raw, begin, end, FACE)
            if event is None:
                continue
            interface_count += 1
            row, port = event[:2]
            source = ip_address(row[1])
            if not any(source in network for network in pools):
                continue
            selected.append(raw)
            minutes.add(row[0])
            origins.add(source)
            outputs[row[6]] += 1
            if row[3] in ("tcp", "udp"):
                transport += 1
                with_port += int(port is not None)
                if resolve is not None and port is not None:
                    # Amostra de registros por protocolo. Desduplicar antes de consultar o socket.
                    proto = row[3]
                    seen[proto] += 1
                    group = samples[proto]
                    key = (row[1], port, proto, event[3])
                    if len(group) < 256:
                        group.append(key)
                    else:
                        slot = random.randrange(seen[proto])
                        if slot < 256:
                            group[slot] = key
        if pools_only:
            return before, selected, len(selected)
        return before, records, total

    report, = live.collect(cfg, end, folder=folder, now=now, decoder=counted)
    coverage = report["coverage"]
    print("Janela UTC", begin, "até", end, "(fim exclusivo)")
    print("Estado", report["state"], "arquivos", coverage["completed"], "/", coverage["expected"],
          "ausentes", len(coverage["missing"]), "erros", len(coverage["errors"]))
    if report["state"] != "observed" or coverage["completed"] != coverage["expected"]:
        print("Janela sem cobertura ou sem observações suficientes. Confira fuso, arquivos e limites.")
        return 2
    matched = sum(outputs.values())
    print("Registros da interface", interface_count, "nos pools", matched,
          "fora dos pools", interface_count-matched)
    print("IPs distintos dos pools", len(origins), "minutos com tráfego dos pools", len(minutes), "/", c.WINDOW)
    print("Saídas dos pools por ifIndex (até 10)", outputs.most_common(10))
    print("Registros TCP/UDP dos pools com porta de origem válida", with_port, "/", transport)
    print("Sinais simulados", "nos pools" if pools_only else "na interface inteira", report["signals"])
    if pools_only and matched != report["observed"]:
        raise ValueError("Contagem de registros inconsistente")
    if review:
        if len(minutes) != c.WINDOW:
            return 2
        return describe(report)
    if len(minutes) != c.WINDOW or not with_port:
        print("Amostra insuficiente para validar a face e as portas.")
        return 2
    if resolve is not None:
        return check_a10(samples, resolve)
    print("Amostra disponível para revisão. Nenhuma atribuição de assinante.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--review-end", metavar="AAAA-MM-DDTHH:MMZ",
                       help="rever sinais nos pools nos cinco minutos anteriores ao fim UTC, sem consulta NAT")
    modes.add_argument("--a10", action="store_true", help="limitar aos pools e conferir o socket NAT local")
    args = parser.parse_args()
    os.environ.update(PATH="/usr/local/bin:/usr/bin:/bin", ORBYMON_SHARED_DECODE="0")
    bidir = bidir_config.read_config("/etc/orbymon/bidir.json")
    profile = bidir_config.load_profile(bidir)
    if bidir["source"] != "huawei" or not profile.get("cgnat_pools"):
        sys.exit("Confira a origem Huawei e os pools do perfil.")
    folder = Path("/var/lib/orbymon/flows/huawei")
    end = live.live_end()-timedelta(minutes=1)
    if args.review_end:
        try:
            end = review_end(args.review_end, end)
        except ValueError:
            parser.error("Use o fim UTC em AAAA-MM-DDTHH:MMZ de uma janela fechada nas últimas 48 horas.")
    begin = end-timedelta(minutes=c.WINDOW)
    zones = ("America/Sao_Paulo", "UTC")
    def available(zone):
        names = c.expected_names(begin, end+timedelta(minutes=live.LOOKAHEAD), zone)
        expected = begin.replace(tzinfo=timezone.utc).timestamp()
        return sum((folder/name).is_file() and abs((folder/name).stat().st_mtime - expected - i*30) < 180
                   for i, name in enumerate(names))
    zone = max(zones, key=available)
    cfg = c.validate(dict(zone=zone, interfaces=[FACE], cgnat_pools=profile["cgnat_pools"],
                          infrastructure=profile.get("infrastructure_public_cidrs", []) +
                          bidir.get("extra_infrastructure_cidrs", [])))
    print("Simulação em memória", FACE["name"], "input_if=16 direction=1", "fuso dos arquivos", zone)
    print("Prefixos de pool no perfil", len(cfg["cgnat_pools"]))
    if args.a10:
        from fmn_filters.a10_nat import lookup_many
        path = Path(bidir["nat_socket"])
        if not path.is_socket() or path.is_symlink():
            sys.exit("Socket NAT local indisponível.")
        def local(keys):
            return lookup_many(str(path), keys, timeout=3, chunk=512, retries=0)
        return preview(cfg, end, folder, live.decode_file, resolve=local)
    return preview(cfg, end, folder, live.decode_file, review=bool(args.review_end))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.exit("Revisar simulação CGNAT ("+type(exc).__name__+").")
