#!/usr/bin/env python3
"""Sobreposição temporária apenas para a próxima execução normal e as seguintes."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

UNIT = "orbymon-reputation.service"
OBS = "orbyflow-soc-observer.service"
TIMER = "orbymon-reputation.timer"
LIVE = Path("/opt/orbymon/src/fmn_filters/reputation.py")
SOURCE = Path(__file__).resolve().parents[1] / "src/fmn_filters/reputation.py"
MODULE = Path("/run/orbyflow-reputation-e3b3105.py")
DROP = Path("/run/systemd/system/orbymon-reputation.service.d/95-orbyflow-pilot.conf")
BASE = "daf5eb818c212aa17fe28e28dbc7636dc32561f943ff5636c6acf76a7c2e832a"
NEW = "18f5a026a0b068cb65fbf6d5579ef197d2974af70ff07d18f754a1ce240d1a33"
SERVICE = "d47ebc7d1c122e91fba6c7edec1375acf0b8067c9021a28a9d223264553342f1"

# f469a95 e fb35af2 diferem somente em Description=OrbyMon/OrbyFlow.
LEGACY_SERVICE = "4598b51bdddb9e5e201aebe0c9b5fde345a2f1d663426f9218fc8ffb5813cdbc"


def config():
    return (f"[Service]\nBindReadOnlyPaths={MODULE}:{LIVE}\n"
            "Environment=PYTHONDONTWRITEBYTECODE=1\n"
            "Environment=PYTHONPYCACHEPREFIX=/run/orbyflow-reputation-cache\n").encode()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ctl(*args):
    return subprocess.check_output(["systemctl", "--no-pager", *args], text=True).strip()


def prop(unit, key):
    return ctl("show", unit, "-p", key, "--value")


def observer():
    ident = prop(OBS, "InvocationID")
    require(ident and prop(OBS, "ActiveState") == "active", "Observador inativo")
    return ident


def publish(path, data):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), 0o644)
        os.link(f.name, path)


def verify():
    require(not DROP.is_symlink() and DROP.read_bytes() == config(), "Configuração divergente")
    require(not MODULE.is_symlink() and digest(MODULE) == NEW, "Módulo divergente")
    require(str(DROP) in prop(UNIT, "DropInPaths").split()
            and f"{MODULE}:{LIVE}" in prop(UNIT, "BindReadOnlyPaths")
            and prop(UNIT, "NeedDaemonReload") == "no", "Sobreposição não confirmada")


def rollback():
    require(not DROP.is_symlink() and DROP.read_bytes() == config(), "Configuração desconhecida")
    require(prop(UNIT, "ActiveState") in ("inactive", "failed"), "Aguarde a rodada terminar")
    DROP.unlink()
    ctl("daemon-reload")
    require(str(MODULE) not in prop(UNIT, "BindReadOnlyPaths"), "Revisar reversão")
    if MODULE.exists() and not MODULE.is_symlink() and digest(MODULE) == NEW:
        MODULE.unlink()
    print("Sobreposição retirada. Agenda preservada.")


def execute(action):
    if action == "rollback":
        return rollback()
    before = observer()
    require(prop(TIMER, "ActiveState") == "active", "Timer inativo")
    module_hash = digest(LIVE)
    fragment = prop(UNIT, "FragmentPath")
    require(fragment and Path(fragment).is_file(), "Unidade de reputação ausente")
    unit_hash = digest(Path(fragment))
    label = {SERVICE: "OrbyFlow", LEGACY_SERVICE: "OrbyMon"}.get(unit_hash)
    print("reputation.py:", "fb35af2" if module_hash == BASE else "divergente", module_hash)
    print(UNIT, label or "divergente", unit_hash)
    require(module_hash == BASE, "Módulo reputation.py diferente da base fb35af2")
    require(label, "Unidade systemd de reputação desconhecida")
    if action == "verify":
        verify()
    else:
        require(digest(SOURCE) == NEW, "Pacote inesperado")
        require(not prop(UNIT, "DropInPaths") and not prop(UNIT, "BindReadOnlyPaths")
                and prop(UNIT, "NeedDaemonReload") == "no"
                and not os.path.lexists(MODULE) and not os.path.lexists(DROP),
                "Há uma personalização ou instalação anterior")
        require(prop(UNIT, "ActiveState") == "inactive", "Aguarde o serviço ficar inativo")
        if action == "apply":
            publish(MODULE, SOURCE.read_bytes())
            installed = False
            try:
                require(digest(MODULE) == NEW, "Falha de integridade")
                subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                                "-p", "User=orbymon", "-p", "Group=orbymon",
                                "-p", f"BindReadOnlyPaths={MODULE}:{LIVE}",
                                "/opt/orbymon/.venv/bin/python", "-IB", "-c",
                                "import sys; sys.path.insert(0,'/opt/orbymon/src'); "
                                "from fmn_filters.reputation import _EvidenceCursor"], check=True)
                require(prop(UNIT, "ActiveState") == "inactive" and observer() == before,
                        "Estado mudou durante a prévia")
                publish(DROP, config())
                installed = True
                ctl("daemon-reload")
                verify()
                require(observer() == before and prop(TIMER, "ActiveState") == "active",
                        "Verifique observador e timer")
            except BaseException:
                if installed:
                    rollback()
                else:
                    MODULE.unlink()
                raise
    require(observer() == before, "Execução do observador mudou")
    print(action, "OK. Observador preservado. Próximo disparo:", prop(TIMER, "NextElapseUSecRealtime"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("check", "apply", "verify", "rollback"))
    args = parser.parse_args()
    require(os.geteuid() == 0, "Execute como root")
    with open("/run/orbyflow-reputation.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            execute(args.action)
        except RuntimeError as exc:
            raise SystemExit(f"Piloto interrompido. {exc}") from None
