"""Atualiza um pacote de dashboards do piloto com observação SOC ativa."""
import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "grafana"))
from organize_dashboards import validated_admin_url
import noc_soc_layout as noc
import capacity_layout as capacity
from operations_layout import HOME, PORTS, TAG, layout

spec = importlib.util.spec_from_file_location("pilot_ui", HERE / "pilot-ui.py")
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)
require = ui.require
STATE = Path("/root/orbyflow-grafana-operacao-v1-backup")
FILES = (PORTS + ".json", HOME + ".json")


def health():
    require(ui.ctl("is-active", "grafana-server.service") == "active", "Grafana inativo.")
    data = ui.command("curl", "-q", "--noproxy", "*", "-kfsS", "--max-time", "10",
                      "https://127.0.0.1:3000/api/health")
    require(json.loads(data)["database"] == "ok", "Verifique a saúde do Grafana.")
    return ui.observer()


def plan_capacity(admin):
    originals = {}
    uids = set()
    for name, uid in capacity.FILES.items():
        path = ui.BOARDS / name
        if not path.exists() and not path.is_symlink() and uid != HOME:
            print("Ausente, preservando catálogo local", name)
            continue
        data, owner = ui.regular(path)
        board = json.loads(data)
        require(board["uid"] == uid and capacity.TAG not in board.get("tags", []),
                f"Confira a versão de {name}.")
        if uid == HOME:
            require(TAG in board.get("tags", []), "Confirme a atualização anterior da Central.")
        originals[name] = data, owner, board
        uids.add(uid)
    port_board = json.loads(ui.regular(ui.BOARDS / (PORTS+".json"))[0])
    require(port_board["uid"] == PORTS and TAG in port_board.get("tags", []),
            "Confirme o painel de cobertura TCP/UDP do piloto.")
    uids.add(PORTS)
    changes = {}
    for name, (data, owner, board) in originals.items():
        updated = capacity.update(board, uids, admin)
        if updated == board:
            print("Sem configuração de redes, mantido", name)
            continue
        new = (json.dumps(updated, ensure_ascii=False, indent=2)+"\n").encode()
        changes[name] = data, new, owner
        print(name, len(updated["panels"]), "painéis previstos")
    return changes


def capacity_files():
    names = json.loads(ui.regular(STATE / "status")[0])["files"]
    require(isinstance(names, list) and HOME+".json" in names and
            len(set(names)) == len(names) and set(names) <= set(capacity.FILES),
            "Lista de arquivos do backup inválida.")
    return tuple(names)


def plan_noc(admin):
    changes = {}
    for name, uid in noc.FILES.items():
        data, owner = ui.regular(ui.BOARDS / name)
        board = json.loads(data)
        require(board["uid"] == uid and noc.TAG not in board.get("tags", []),
                f"Confira a versão de {name}.")
        updated = noc.modernize(board, set(noc.FILES.values()), admin)
        new = (json.dumps(updated, ensure_ascii=False, indent=2)+"\n").encode()
        changes[name] = data, new, owner
        print(name, len(updated["panels"]), "painéis previstos")
    return changes


def plan(admin):
    uids = {HOME, PORTS}
    overview = ui.BOARDS / "orbyflow-overview.json"
    if overview.exists() and json.loads(ui.regular(overview)[0])["uid"] == "orbyflow-ddos-overview":
        uids.add("orbyflow-ddos-overview")
    changes = {}
    for name in FILES:
        data, owner = ui.regular(ui.BOARDS / name)
        board = json.loads(data)
        require(board["uid"] + ".json" == name and TAG not in board.get("tags", []),
                f"Confira a versão de {name}.")
        if board["uid"] == PORTS:
            variables = {v["name"] for v in board["templating"]["list"]}
            require({"src_class", "dst_class", "src_family", "dst_family"} <= variables,
                    "Faltam filtros de IP do piloto.")
        updated = layout(board, uids, admin)
        new = (json.dumps(updated, ensure_ascii=False, indent=2)+"\n").encode()
        changes[name] = data, new, owner
        print(name, len(updated["panels"]), "painéis previstos")
    return changes


def restore():
    pending = []
    for name in FILES:
        data, owner = ui.regular(ui.BOARDS / name)
        old = ui.regular(STATE / ("old-"+name))[0]
        new = ui.regular(STATE / ("new-"+name))[0]
        require(data in (old, new), f"Edição posterior em {name}. Reversão interrompida.")
        if data != old:
            pending.append((name, old, new, owner))
    for name, old, new, owner in pending:
        path = ui.BOARDS / name
        require(ui.regular(path) == (new, owner), "Arquivo alterado durante reversão.")
        ui.atomic(path, old, owner)
        require(ui.regular(path) == (old, owner), "Confira a restauração.")
    print("Originais conferidos. Backup preservado em", STATE)


def verify():
    info = json.loads(ui.regular(STATE / "status")[0])
    require(health() == info["observer"], "A execução do observador mudou.")
    for name in FILES:
        require(ui.regular(ui.BOARDS / name)[0] == ui.regular(STATE / ("new-"+name))[0],
                f"Arquivo divergente em {name}.")
    log = ui.command("journalctl", "-u", "grafana-server.service", "--since",
                     "@"+str(info["since"]), "--no-pager", "-o", "cat").lower()
    require(not any(b"provisioning.dashboard" in line and b"level=error" in line
                    for line in log.splitlines()), "Erro de provisionamento. Confira o journal do Grafana.")
    print("Arquivos, saúde do Grafana e execução do observador conferidos. Valide as telas no navegador.")


def apply(changes, token):
    STATE.mkdir(mode=0o700)
    print("Backup", STATE)
    for name, (old, new, owner) in changes.items():
        for prefix, data in (("old-", old), ("new-", new)):
            path = STATE / (prefix+name)
            path.write_bytes(data)
            require(ui.regular(path)[0] == data, "Falha ao conferir backup.")
    (STATE / "status").write_text(json.dumps(dict(observer=token, since=int(time.time()), files=list(changes))))
    written = []
    try:
        require(health() == token, "Observador mudou antes da instalação.")
        for name, (old, new, owner) in changes.items():
            path = ui.BOARDS / name
            require(ui.regular(path) == (old, owner), f"Alteração concorrente em {name}.")
            ui.atomic(path, new, owner)
            written.append(name)
        verify()
    except BaseException:
        for name in reversed(written):
            old, new, owner = changes[name]
            path = ui.BOARDS / name
            if ui.regular(path) == (new, owner):
                ui.atomic(path, old, owner)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["check", "apply", "verify", "rollback"])
    global STATE, FILES
    packages = parser.add_mutually_exclusive_group()
    packages.add_argument("--capacity", action="store_true", help="CGNAT, trânsito e cobertura")
    packages.add_argument("--noc-soc", action="store_true", help="pacote independente NOC e SOC")
    parser.add_argument("--admin-url", default="")
    args = parser.parse_args()
    if args.noc_soc:
        STATE = Path("/root/orbyflow-grafana-noc-soc-v1-backup")
        FILES = tuple(noc.FILES)
    if args.capacity:
        STATE = Path("/root/orbyflow-grafana-capacidade-v1-backup")
    require(os.geteuid() == 0, "Execute como root.")
    require(ui.BOARDS.resolve() == ui.BOARDS and STATE.resolve() == STATE, "Diretório inesperado.")
    with open("/run/orbyflow-ui.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.capacity and args.mode in ("rollback", "verify"):
            FILES = capacity_files()
        if args.mode == "rollback":
            return restore()
        if args.mode == "verify":
            return verify()
        require(not STATE.exists(), "Já existe backup. Use verify ou confira a instalação.")
        token = health()
        planner = plan_capacity if args.capacity else plan_noc if args.noc_soc else plan
        changes = planner(validated_admin_url(args.admin_url))
        FILES = tuple(changes)
        if args.mode == "apply":
            apply(changes, token)
        else:
            print("Prévia concluída. Nenhum painel alterado.")


if __name__ == "__main__":
    try:
        main()
    except (ui.Stop, ValueError) as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit(f"Interrompido ({type(exc).__name__}). Confira arquivos e backup antes de repetir.")
