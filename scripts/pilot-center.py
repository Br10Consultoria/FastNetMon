"""Central por IP sobre o piloto 018eca0. Apenas o Admin é reiniciado."""
import argparse
import fcntl
import importlib.util
import os
from pathlib import Path
import sys
import tempfile

spec = importlib.util.spec_from_file_location("review", Path(__file__).with_name("pilot-ui-review.py"))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
ui = review.ui
REV = "c6aba1e950a72791b578adde374ac90c62a17dea"
STAGE = Path("/opt/orbyflow-ui-c6aba1e")
BACKUP = Path("/root/orbyflow-ui-c6aba1e-backup")
OLD = review.UPDATED + b"Environment=ORBYMON_SAMPLING_HUAWEI=1024\n"
NEW = OLD.replace(bytes(review.NEXT), bytes(STAGE))
FILES = ("admin/app.py", "admin/static/admin.css", "admin/templates/attack_detail.html",
         "admin/templates/attacks.html", "admin/templates/base.html", "admin/templates/ip_evidence.html",
         "admin/templates/soc_simulation.html", "attacks.py", "evidence_triage.py",
         "investigation_reports.py", "ip_evidence.py", "soc_simulation.py")


def prepare(folder, verify=True):
    review.prepare(folder, verify=verify)
    for file in folder.rglob("*"):
        if file.is_file():
            old = review.NEXT / file.relative_to(folder)
            ui.require(old.resolve() == old and ui.regular(old)[0] == file.read_bytes(),
                       f"Arquivo local divergente preservado em {file.name}.")
    for name in FILES:
        path = folder / "fmn_filters" / name
        path.write_bytes(ui.blob(REV, "src/fmn_filters/"+name))
        path.chmod(0o644)
    ui.command(ui.PYTHON, "-IB", "-c", """
import sys
sys.path.insert(0,sys.argv[1])
from fmn_filters.admin.app import create_app
from fmn_filters import investigation_reports, soc_simulation, attacks, ip_evidence
app = create_app(env={"ORBYMON_ADMIN_TESTING":"1"})
assert "/simulador-soc" in {r.rule for r in app.url_map.iter_rules()}
for name in ("base.html","attacks.html","attack_detail.html","ip_evidence.html","soc_simulation.html"):
    app.jinja_env.get_template(name)
""", str(folder))


def restore():
    ui.require(BACKUP.resolve()==BACKUP and BACKUP.stat().st_uid==os.geteuid()
               and not BACKUP.stat().st_mode & 0o077, "Backup inesperado.")
    ui.require(ui.regular(BACKUP / "previous.conf")[0]==OLD, "Backup divergente.")
    review.activate(NEW, OLD, review.NEXT, None)
    print("Admin anterior restaurado. Login HTTP 200.")


def publish(folder, token):
    ui.require(ui.observer()==token and ui.regular(ui.DROP)[0]==OLD, "Perfil alterado.")
    BACKUP.mkdir(mode=0o700)
    (BACKUP / "previous.conf").write_bytes(OLD)
    folder.rename(STAGE)
    print("Backup", BACKUP, flush=True)
    try:
        review.activate(OLD, NEW, STAGE, token)
        for route in ("simulador-soc","evidencias-ip","ataques"):
            status = ui.command("curl","-ksS","--max-time","5","-o","/dev/null","-w","%{http_code}",
                                "https://127.0.0.1:8443/"+route)
            ui.require(status==b"302", "Verifique a proteção da rota "+route)
        ui.require(ui.observer()==token, "A execução do observador mudou.")
    except BaseException:
        if ui.regular(ui.DROP)[0]==NEW:
            print("Falha na publicação. Tentando restaurar a interface.", flush=True)
            restore()
        raise
    print("Central c6aba1e instalada. Login HTTP 200. Rotas protegidas. Observador preservado.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("check","apply","rollback"))
    mode = parser.parse_args().mode
    ui.require(os.geteuid()==0, "Execute como root.")
    with open("/run/orbyflow-ui.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_NB | fcntl.LOCK_EX)
        for p in (ui.DROP.parent,review.NEXT):
            ui.require(p.resolve()==p and not p.stat().st_uid and not p.stat().st_mode & 0o022,
                       "Diretório inesperado.")
        if mode=="rollback":
            restore()
            return
        ui.require(ui.regular(ui.DROP)[0]==OLD, "Esperado piloto 018eca0 com referência 1024.")
        ui.require(not any(p.exists() or p.is_symlink() for p in (STAGE,BACKUP)),
                   "Área da Central já existente. Não sobrescrever.")
        token = ui.observer()
        review.running(review.NEXT)
        with tempfile.TemporaryDirectory(dir="/opt") as temp:
            prepare(Path(temp))
            if mode=="apply":
                publish(Path(temp),token)
            else:
                print("Pacote validado. Nenhum serviço alterado.")


if __name__=="__main__":
    try:
        main()
    except ui.Stop as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit(f"Interrompido ({type(exc).__name__}). Confira o Admin e o backup antes de repetir.")
