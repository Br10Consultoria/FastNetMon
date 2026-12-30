"""Prévia Huawei/A10 do piloto. Executar por stdin como orbymon, com python -IB."""
from collections import Counter
from datetime import timedelta, timezone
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


def preview(cfg, end, folder, decoder, now=None):
    begin = end - timedelta(minutes=c.WINDOW)
    pools = [ip_network(x) for x in cfg["cgnat_pools"]]
    origins, minutes, outputs = set(), set(), Counter()
    with_port = transport = 0

    def counted(path, stamp, **kwargs):
        nonlocal with_port, transport
        before, records, total = decoder(path, stamp, **kwargs)
        for raw in records:
            event = live.extract(raw, begin, end, FACE)
            if event is None:
                continue
            row, port = event[:2]
            source = ip_address(row[1])
            if not any(source in network for network in pools):
                continue
            minutes.add(row[0])
            origins.add(source)
            outputs[row[6]] += 1
            if row[3] in ("tcp", "udp"):
                transport += 1
                with_port += int(port is not None)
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
    print("Registros da interface", report["observed"], "nos pools", matched,
          "fora dos pools", report["observed"]-matched)
    print("IPs distintos dos pools", len(origins), "minutos com tráfego dos pools", len(minutes), "/", c.WINDOW)
    print("Saídas dos pools por ifIndex (até 10)", outputs.most_common(10))
    print("Registros TCP/UDP dos pools com porta de origem válida", with_port, "/", transport)
    print("Sinais simulados na interface inteira", report["signals"])
    if len(minutes) != c.WINDOW or not with_port:
        print("Amostra insuficiente para validar a face e as portas.")
        return 2
    print("Amostra disponível para revisão. Nenhuma atribuição de assinante.")
    return 0


def main():
    os.environ.update(PATH="/usr/local/bin:/usr/bin:/bin", ORBYMON_SHARED_DECODE="0")
    bidir = bidir_config.read_config("/etc/orbymon/bidir.json")
    profile = bidir_config.load_profile(bidir)
    if bidir["source"] != "huawei" or not profile.get("cgnat_pools"):
        sys.exit("Confira a origem Huawei e os pools do perfil.")
    folder = Path("/var/lib/orbymon/flows/huawei")
    end = live.live_end()-timedelta(minutes=1)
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
    return preview(cfg, end, folder, live.decode_file)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.exit("Revisar simulação CGNAT ("+type(exc).__name__+").")
