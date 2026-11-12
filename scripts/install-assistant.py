#!/usr/bin/env python3
"""Assistente de primeira instalacao: coleta parametros e ativa apenas pipelines suportados.

A configuracao escolhida e guardada em /root com permissoes 0600.
Nao configura equipamentos, firewall, nem anuncia rotas BGP.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PROFILE = Path("/root/.orbyflow-install-profile.json")
BASE = Path("/opt/orbymon")


def ip(value):
    return str(ipaddress.ip_address(value)) if value else ""


def entries(value):
    return [x for x in re.split(r"[\s,;]+", value.strip()) if x]


def cidrs(value, version=4, public=False, shared=False):
    result = []
    for item in entries(value):
        net = ipaddress.ip_network(item, strict=True)
        if net.version != version or (public and not net.is_global):
            raise ValueError("prefixo invalido ou nao publico: " + item)
        if shared and not net.subnet_of(ipaddress.ip_network("100.64.0.0/10")):
            raise ValueError("CGNAT privado precisa estar dentro de 100.64.0.0/10")
        result.append(str(net))
    if len(result) != len(set(result)):
        raise ValueError("prefixo repetido")
    return result


def indexes(value):
    result = []
    for entry in entries(value):
        if not entry.isdecimal() or not 1 <= int(entry) <= 4294967295:
            raise ValueError("ifIndex fora da faixa: " + entry)
        result.append(int(entry))
    return sorted(set(result))


def asns(value):
    result = []
    for entry in entries(value):
        if not entry.isdecimal() or not 1 <= int(entry) <= 4294967295:
            raise ValueError("ASN invalido: " + entry)
        result.append(int(entry))
    return sorted(set(result))


def choose(label, options, default):
    while True:
        print("\n" + label)
        for key, desc in options.items():
            print("  " + key + ") " + desc)
        choice = input("Opcao [" + default + "]: ").strip() or default
        if choice in options:
            return choice
        print("Opcao invalida.")


def ask(label, validator, default=""):
    while True:
        value = input(label + (" [" + default + "]" if default else "") + ": ").strip()
        value = value or default
        try:
            return validator(value)
        except ValueError as exc:
            print("Valor invalido:", exc)


def store_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    # Nunca substituir um link simbolico ou criar arquivo com permissoes amplas.
    if path.is_symlink():
        raise ValueError("recusado caminho simbolico: " + str(path))
    fd, temp = tempfile.mkstemp(prefix=".orbyflow-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        if path.exists():
            st = path.stat()
            os.fchmod(fd, st.st_mode & 0o777)
            os.fchown(fd, st.st_uid, st.st_gid)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(obj, output, indent=2, ensure_ascii=False)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def backup_write(path, obj):
    real = path.resolve(strict=True)
    # /etc/orbymon e /etc/orbymon/managed sao os locais autorizados.
    if not real.is_relative_to(Path("/etc/orbymon/")):
        raise ValueError("arquivo de configuracao fora de /etc/orbymon: " + str(real))
    backup = real.with_name(real.name + ".bak.wizard")
    if not backup.exists():
        shutil.copy2(real, backup)
    store_json(real, obj)


def load_profile():
    if PROFILE.is_symlink():
        raise ValueError("perfil simbolico recusado")
    if PROFILE.stat().st_mode & 0o077:
        raise ValueError("perfil nao esta protegido (precisa 0600)")
    p = json.loads(PROFILE.read_text(encoding="utf-8"))
    if p.get("version") != 1 or p.get("primary") not in ("none", "huawei", "mikrotik"):
        raise ValueError("perfil de instalacao invalido")
    if p.get("cgnat_vendor") not in ("none", "a10", "mikrotik", "hillstone"):
        raise ValueError("CGNAT desconhecido")
    if not set(p.get("exporters", [])).issubset({"huawei", "mikrotik"}):
        raise ValueError("exportadores invalidos")
    return p


def collect():
    print("\n=== ORBYFLOW: CONFIGURACAO ASSISTIDA ===")
    print("Coleta e dashboards ativados automaticamente conforme a escolha.")
    print("BGP/RTBH permanece em simulacao; o wizard nao altera roteadores.")
    kind = choose("Roteador(es) que exportam NetFlow/IPFIX:", {
        "1": "Huawei (NetStream UDP/2056)",
        "2": "MikroTik (Traffic Flow UDP/2057)",
        "3": "Huawei + MikroTik (fontes separadas)",
        "4": "Nenhum agora (modo neutro)",
    }, "1")
    exporters = {"1": ["huawei"], "2": ["mikrotik"],
                 "3": ["huawei", "mikrotik"], "4": []}[kind]
    # F4 possui uma unica fonte por instancia; a Fase 2 recebe ambas.
    primary = ("huawei" if "huawei" in exporters else
               "mikrotik" if "mikrotik" in exporters else "none")
    if len(exporters) > 1:
        print("AVISO: Fase 2 importa as duas fontes; F4 usara apenas Huawei.")
        print("O rollup F4 multi-origem com deduplicacao ainda nao esta disponivel.")
    nat = choose("Equipamento de CGNAT:", {
        "1": "A10 Thunder (parser NAT suportado)",
        "2": "MikroTik (logs NAT: integracao ainda nao homologada)",
        "3": "Hillstone (logs NAT: integracao ainda nao homologada)",
        "4": "Nenhum / nao configurar agora",
    }, "4")
    nat_vendor = {"1": "a10", "2": "mikrotik",
                  "3": "hillstone", "4": "none"}[nat]
    a10_ip = ""
    if nat_vendor == "a10":
        a10_ip = ask("IP de origem do syslog A10 (Enter = configurar depois)", ip)
        if not a10_ip:
            print("Sem origem A10, receptor TCP/5514 nao sera iniciado.")
    if nat_vendor in ("mikrotik", "hillstone"):
        print("A coleta de NetFlow pode funcionar, mas a correlacao NAT por portas")
        print("fica PENDENTE: falta adaptador validado para o formato dos logs.")

    provider = ask("Nome do provedor (opcional)", lambda x: x[:80])
    asn = ask("ASN(s) do provedor, separados por virgula (opcional)", asns)
    protected = ask("Blocos IPv4 publicos protegidos, CIDR (opcional)", lambda x: cidrs(x, public=True))
    pools = ask("Pools IPv4 publicos de CGNAT, CIDR (opcional)", lambda x: cidrs(x, public=True))
    private = ask("Rede(s) privadas CGNAT 100.64/10, CIDR (opcional)",
                  lambda x: cidrs(x, shared=True))
    idx = ask("ifIndex dos uplinks observados pelo NetFlow (opcional)", indexes)
    bgp = choose("Fabricante do roteador BGP para futura mitigacao RTBH:", {
        "1": "Huawei",
        "2": "MikroTik",
        "3": "Nenhum / configurar depois",
    }, "3")
    peer = ""
    if bgp != "3":
        peer = ask("IP do peer BGP (opcional, NAO inicia sessao)", ip)
    if pools and not protected:
        raise ValueError("informe os blocos publicos protegidos antes dos pools")
    if pools:
        parents = [ipaddress.ip_network(x) for x in protected]
        for pool in pools:
            if not any(ipaddress.ip_network(pool).subnet_of(p) for p in parents):
                raise ValueError("pool fora dos blocos protegidos: " + pool)
    p = {"version": 1, "exporters": exporters, "primary": primary,
         "cgnat_vendor": nat_vendor, "a10_source_ip": a10_ip,
         "bgp_vendor": {"1": "huawei", "2": "mikrotik", "3": "none"}[bgp],
         "bgp_peer_ip": peer,
         "provider_name": provider, "asns": asn,
         "protected_cidrs": protected, "cgnat_pools": pools,
         "inside_private_cidrs": private, "observation_ifindexes": idx}
    print("\nResumo: exportadores=" + ",".join(exporters or ["nenhum"]) +
          ", CGNAT=" + nat_vendor +
          ", blocos=" + str(len(protected)) +
          ", uplinks=" + str(len(idx)))
    if input("Confirmar configuracao? [S/n]: ").strip().lower() in ("n", "nao"):
        raise ValueError("instalacao assistida cancelada")
    store_json(PROFILE, p)
    print("Perfil salvo em " + str(PROFILE) + " (root/0600).")


def install_args():
    p = load_profile()
    print("1" if "huawei" in p["exporters"] else "0")
    print("1" if "mikrotik" in p["exporters"] else "0")
    print(p["a10_source_ip"] if p["cgnat_vendor"] == "a10" else "")


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True)


def apply():
    p = load_profile()
    if p["primary"] == "none":
        print("Wizard: modo neutro, sem fontes para importar.")
        return
    # Sem retencao, a coleta de flows pode encher o disco mesmo sem F4.
    systemctl("enable", "--now", "orbymon-retention.timer")
    from fmn_filters.cgnat_baseline import validate_config as validate_profile
    from fmn_filters.bidir_config import validate_config as validate_bidir, build_scopes

    profile_file = Path("/etc/orbymon/cgnat-profiles.json")
    config_file = Path("/etc/orbymon/bidir.json")
    prof = json.loads(profile_file.read_text(encoding="utf-8"))
    config = json.loads(config_file.read_text(encoding="utf-8"))

    if p["protected_cidrs"]:
        prof["protected_cidrs"] = p["protected_cidrs"]
        prof["cgnat_pools"] = p["cgnat_pools"]
        prof["inside_private_cidrs"] = p["inside_private_cidrs"]
        # Outros papéis classificados da instalacao antiga podem conflitar;
        # o validador bloqueia gravacoes incoerentes.
        prof["cgnat_pool_metadata"] = {
            key: {"name": key, "max_users_per_ip": 32} for key in p["cgnat_pools"]}
        validate_profile(prof)
    config["source"] = p["primary"]
    config["provider_name"] = p["provider_name"]
    config["asns"] = p["asns"]
    config["a10_sources"] = [p["a10_source_ip"]] if p["a10_source_ip"] else []
    config["observation_ifindexes"] = {"in": p["observation_ifindexes"],
                                      "out": p["observation_ifindexes"]}
    # Se faltam blocos/ifIndex, habilita somente os coletores e a Fase 2.
    # Ainda assim a pessoa pode ver NetFlow no painel de IPs.
    ready = bool(prof["protected_cidrs"] and p["observation_ifindexes"])
    config["enabled"] = ready
    validate_bidir(config)
    build_scopes(config, prof)
    if p["protected_cidrs"]:
        backup_write(profile_file, prof)
    backup_write(config_file, config)
    print("Wizard: fonte F4 = " + p["primary"] + ", detector = " +
          ("passivo habilitado" if ready else "aguarda blocos e/ou ifIndex"))

    if not prof["protected_cidrs"]:
        print("PENDENTE: cadastre blocos protegidos no Painel > Rede antes do rollup F4.")
    else:
        systemctl("enable", "--now", "orbymon-flow-rollup-huawei.timer")
        systemctl("start", "orbymon-flow-rollup-huawei.service")
        print("F4 rollup ativo.")
        if ready:
            systemctl("enable", "--now", "orbymon-bidir-huawei.timer")
            systemctl("enable", "--now", "orbymon-calibrate.timer")
            print("Detector passivo F4 e calendario de calibracao (somente relatorio) ativos.")
        else:
            print("PENDENTE: preencha ifIndex em Painel > Bordas para ativar o detector.")
    if p["cgnat_vendor"] in ("mikrotik", "hillstone"):
        print("PENDENTE: parser de log NAT %s; sem atribuicao assinante/porta." % p["cgnat_vendor"])
    if p["cgnat_vendor"] == "a10" and not p["a10_source_ip"]:
        print("PENDENTE: IP origem do A10 para habilitar receptor de log NAT.")
    mode_file = Path("/etc/orbymon/mitigation.json")
    mode = json.loads(mode_file.read_text(encoding="utf-8")).get("mode", "simulate") if mode_file.exists() else "simulate"
    print("Mitigacao BGP: modo atual = " + mode + "; wizard nao configura sessao nem anuncia rotas.")
    if mode not in ("off", "simulate"):
        print("ATENCAO: instalacao existente ja possui mitigacao ativa; wizard preservou esse modo.")


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--collect", action="store_true")
    g.add_argument("--install-args", action="store_true")
    g.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    if os.geteuid() != 0:
        ap.error("execute como root")
    if args.collect:
        collect()
    elif args.install_args:
        install_args()
    else:
        apply()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, FileNotFoundError, subprocess.CalledProcessError) as exc:
        sys.exit("ORBYFLOW WIZARD ERRO: " + str(exc))
