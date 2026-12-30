"""Segunda etapa do Admin, exclusiva para o piloto que recebeu 3f061cf."""
import argparse
import fcntl
import importlib.util
import os
from pathlib import Path
import sys
import tempfile

spec = importlib.util.spec_from_file_location("pilot_ui", Path(__file__).with_name("pilot-ui.py"))
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)

REV = "e0032b42156593641f39e7dddb13243be72f8068"
NEXT = Path("/opt/orbyflow-ui-e0032b4")
BACKUP = Path("/root/orbyflow-ui-e0032b4-backup")
UPDATED = ui.CONFIG.replace(bytes(ui.STAGE), bytes(NEXT))
CHANGES = (*ui.FILES, "admin/static/admin.css")


def prepare(folder, verify=True):
    ui.package(folder, verify=verify)
    root = folder / "fmn_filters"
    for path in root.rglob("*"):
        if path.is_file():
            old = ui.STAGE / path.relative_to(folder)
            ui.require(not old.is_symlink() and ui.regular(old)[0] == path.read_bytes(),
                       f"Arquivo do primeiro piloto diferente em {path.name}. Preservado.")
    for name in CHANGES:
        (root / name).write_bytes(ui.blob(REV, "src/fmn_filters/" + name))
    ui.command(ui.PYTHON, "-IB", "-c", """
import sys
sys.path.insert(0,sys.argv[1])
from fmn_filters.admin.app import create_app
from fmn_filters.soc_triage import confidence
from fmn_filters.port_investigation import scope_context
app = create_app(env={"ORBYMON_ADMIN_TESTING":"1","ORBYMON_SAMPLING_HUAWEI":"1024"})
for name in ("attacks.html","attack_detail.html","port_investigation.html"):
    app.jinja_env.get_template(name)
assert "Capacidade" in confidence({"detection":"nat"})
""", str(folder))


def running(folder):
    ui.healthy()
    pid = int(ui.ctl("show", ui.ADMIN, "-p", "MainPID", "--value"))
    actual = Path(f"/proc/{pid}/root") / ui.LIVE.relative_to("/") / "admin/app.py"
    ui.require(pid > 1 and actual.samefile(folder / "fmn_filters/admin/app.py"),
               "O processo do Admin usa outro pacote.")


def activate(expected, desired, folder, token):
    data, meta = ui.regular(ui.DROP)
    ui.require(data == expected and meta[0] == os.geteuid() and not meta[2] & 0o022,
               "Configuração do Admin alterada. Preservada.")
    if token:
        ui.require(ui.observer() == token, "Observador mudou antes da troca.")
    ui.atomic(ui.DROP, desired, meta)
    ui.ctl("daemon-reload")
    ui.ctl("restart", ui.ADMIN)
    running(folder)
    if token:
        ui.require(ui.observer() == token, "Execução do observador mudou.")


def restore():
    ui.require(BACKUP.resolve() == BACKUP and BACKUP.stat().st_uid == os.geteuid()
               and not BACKUP.stat().st_mode & 0o077, "Backup inseguro.")
    old = ui.regular(BACKUP / "previous.conf")[0]
    new = ui.regular(BACKUP / "review.conf")[0]
    ui.require(old == ui.CONFIG and new.startswith(UPDATED), "Backup incompatível.")
    activate(new, old, ui.STAGE, None)
    print("Admin anterior restaurado. Login HTTP 200. Backup mantido.")


def publish(folder, config, token):
    BACKUP.mkdir(mode=0o700)
    (BACKUP / "previous.conf").write_bytes(ui.CONFIG)
    (BACKUP / "review.conf").write_bytes(config)
    folder.rename(NEXT)
    print("Backup", BACKUP, flush=True)
    try:
        activate(ui.CONFIG, config, NEXT, token)
    except BaseException:
        if ui.regular(ui.DROP)[0] == config:
            print("Falha na ativação. Restaurando o Admin anterior.", flush=True)
            restore()
        raise
    print("Admin e0032b4 ativo. Login HTTP 200. Mesma execução do observador SOC.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check","apply","rollback"))
    parser.add_argument("--sampling", type=int, help="Referência Huawei declarada pelo operador")
    args = parser.parse_args()
    ui.require(os.geteuid() == 0, "Execute como root.")
    with open("/run/orbyflow-ui.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in (ui.DROP.parent, ui.STAGE):
            ui.require(path.resolve() == path and not path.stat().st_uid
                       and not path.stat().st_mode & 0o022, "Diretório inesperado.")
        if args.mode == "rollback":
            restore()
            return
        config = UPDATED
        if args.sampling is not None:
            ui.require(1 <= args.sampling <= 999999999, "Referência inválida.")
            config += f"Environment=ORBYMON_SAMPLING_HUAWEI={args.sampling}\n".encode()
            print("Referência visual Huawei 1/" + str(args.sampling) + ". Sem reescala.")
        ui.require(ui.regular(ui.DROP)[0] == ui.CONFIG, "Esperada a interface de 3f061cf.")
        ui.require(not any(p.exists() or p.is_symlink() for p in (NEXT, BACKUP)),
                   "Área de revisão já existente. Não sobrescrever.")
        token = ui.observer()
        running(ui.STAGE)
        with tempfile.TemporaryDirectory(dir="/opt") as temp:
            prepare(Path(temp))
            if args.mode == "apply":
                publish(Path(temp), config, token)
            else:
                print("Base, interface, login e observador conferidos. Nenhum serviço alterado.")


if __name__ == "__main__":
    try:
        main()
    except ui.Stop as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit(f"Interrompido ({type(exc).__name__}). Confira o Admin e o backup antes de continuar.")
