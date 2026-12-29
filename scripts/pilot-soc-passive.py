#!/usr/bin/env python3
"""Piloto fb35af2. Saúde temporária e primeira medição passiva, sem habilitar timers."""
import argparse
import fcntl
import grp
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent
DOCTOR = runpy.run_path(str(HERE / "orbyflow-doctor.py"))
SOURCE = HERE.parent / "src/fmn_filters"
HEALTH = "orbymon-health.service"
RUNTIME = Path("/run/orbyflow-pilot-soc")
MODULE = RUNTIME / "health.py"
DROP = Path("/run/systemd/system/orbymon-health.service.d/99-orbyflow-pilot.conf")
TARGET = "/opt/orbymon/src/fmn_filters/health.py"
CONFIG = (f"[Service]\nBindReadOnlyPaths={MODULE}:{TARGET}\n"
          "Environment=PYTHONPYCACHEPREFIX=/run/orbyflow-pilot-soc/cache\n").encode()


class Stop(Exception):
    pass


def ctl(*args):
    return DOCTOR["command"]("systemctl", "--no-pager", *args)


def show(unit):
    fields = "LoadState,ActiveState,UnitFileState,NeedDaemonReload,DropInPaths,ExecStart,BindReadOnlyPaths"
    return dict(line.split("=", 1) for line in ctl("show", unit, "--property=" + fields).splitlines()
                if "=" in line)


def preflight():
    _, versions = DOCTOR["installed_modules"]()
    if versions.count("=fb35af2") != len(DOCTOR["LEGACY_SOC"]):
        raise Stop("Módulos ou unidade diferentes do perfil fb35af2. Preservados.")
    timer = show("orbymon-filter-rules.timer")
    service = show("orbymon-filter-rules.service")
    if (timer.get("ActiveState") != "inactive" or timer.get("UnitFileState") != "disabled"
            or service.get("ActiveState") != "inactive" or service.get("DropInPaths")
            or any(u.get("LoadState") != "loaded" or u.get("NeedDaemonReload") != "no"
                   for u in (timer, service))):
        raise Stop("Verifique o timer e o serviço de filtros. Nenhum deles deve estar em execução.")
    if DOCTOR["passive_timers"]()[0] or DOCTOR["hourly_windows"]()[0]:
        raise Stop("Agenda ou cobertura horária fora do perfil certificado.")
    if DOCTOR["mitigation"]()[0] == DOCTOR["CRITICAL"]:
        raise Stop("Revisar modo de mitigação, BGP e ações pendentes.")
    if DOCTOR["ingestion"]()[0]:
        raise Stop("Ingestão sem atualização recente.")
    if DOCTOR["health"]()[0] == DOCTOR["CRITICAL"]:
        raise Stop("Saúde crítica ou desatualizada.")
    health = show(HEALTH)
    if ("fmn_filters.health" not in health.get("ExecStart", "") or health.get("NeedDaemonReload") != "no"
            or show("orbymon-health.timer").get("ActiveState") != "active"):
        raise Stop("Agenda ou comando da saúde indisponível.")
    if TARGET in health.get("BindReadOnlyPaths", "") and str(DROP) not in health.get("DropInPaths", "").split():
        raise Stop("A saúde já tem uma substituição local.")
    sql = DOCTOR["sql"]
    tables = "('orby_filter_rule_samples','orby_filter_rule_state')"
    if (sql("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='orbymon' "
            "AND ENGINE='InnoDB' AND TABLE_NAME IN " + tables) != "2"
            or sql("SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='orbymon' "
                   "AND EVENT_OBJECT_TABLE IN " + tables) != "0"):
        raise Stop("Verifique mecanismo transacional e gatilhos das tabelas de filtros.")
    print("Perfil fb35af2 conferido. Filtros parados, agenda horária e ingestão verificadas.")


def check_empty():
    counts = DOCTOR["sql"]("""SELECT
        (SELECT COUNT(*) FROM orby_filter_rules WHERE enabled=1),
        (SELECT COUNT(*) FROM orby_filter_rule_state s JOIN orby_filter_rules r ON r.id=s.rule_id WHERE r.enabled=1),
        (SELECT COUNT(*) FROM orby_filter_rule_samples s JOIN orby_filter_rules r ON r.id=s.rule_id WHERE r.enabled=1),
        (SELECT COUNT(*) FROM orby_filter_incidents WHERE status<>'resolved')""").split()
    if counts != ["18", "0", "0", "0"]:
        raise Stop("Esperadas 18 regras sem estado, amostras ou incidentes abertos. Histórico preservado.")


def directory(path):
    if not path.exists():
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    if (path.is_symlink() or not path.is_dir() or path.stat().st_uid or path.stat().st_mode & 0o022
            or not path.stat().st_mode & 0o001):
        raise Stop("Diretório local inesperado. Preservado.")


def same(path, content):
    if (path.is_symlink() or not path.is_file() or path.stat().st_uid or path.stat().st_mode & 0o022
            or path.read_bytes() != content):
        raise Stop("Arquivo temporário diferente do esperado. Preservado.")


def publish(path, content):
    if path.exists() or path.is_symlink():
        same(path, content)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fchmod(tmp.fileno(), 0o644)
        os.link(tmp.name, path)


def loaded():
    props = show(HEALTH)
    return (str(DROP) in props.get("DropInPaths", "").split()
            and str(MODULE) in props.get("BindReadOnlyPaths", "")
            and TARGET in props.get("BindReadOnlyPaths", "")
            and props.get("NeedDaemonReload") == "no")


def rollback():
    if DROP.exists() or DROP.is_symlink():
        same(DROP, CONFIG)
        DROP.unlink()
    ctl("daemon-reload")
    props = show(HEALTH)
    if str(DROP) in props.get("DropInPaths", "") or str(MODULE) in props.get("BindReadOnlyPaths", ""):
        raise Stop("Reversão da saúde não confirmada.")
    print("Saúde sem a substituição do piloto. Dados e timers preservados.")


def prepared():
    if not DROP.exists() and not DROP.is_symlink():
        return False
    same(DROP, CONFIG)
    same(MODULE, (SOURCE / "health.py").read_bytes())
    if not loaded():
        raise Stop("A unidade não carregou a substituição esperada.")
    return True


def prepare():
    if prepared():
        print("Saúde temporária já preparada.")
        return
    directory(RUNTIME)
    directory(DROP.parent)
    publish(MODULE, (SOURCE / "health.py").read_bytes())
    publish(DROP, CONFIG)
    try:
        ctl("daemon-reload")
        if not prepared():
            raise Stop("Complemento da saúde não encontrado.")
        wait_for_health()
    except (Exception, KeyboardInterrupt):
        rollback()
        raise
    print("Saúde temporária preparada em /run. Nenhum timer alterado.")


def wait_for_health():
    print("Conferindo o resultado da saúde (até 180 segundos).", flush=True)
    for attempt in range(37):
        confirmed = DOCTOR["sql"]("""SELECT COUNT(*) FROM orby_health WHERE check_key='filter_rules'
            AND status='unknown' AND detail LIKE 'Timer desabilitado.%'
            AND updated_at BETWEEN UTC_TIMESTAMP()-INTERVAL 4 MINUTE AND UTC_TIMESTAMP()""")
        if confirmed == "1":
            return
        if attempt < 36:
            time.sleep(5)
    raise Stop("Saúde não confirmou o estado pendente. Não foi iniciada a rodada.")


def previous_run():
    # d3d8097 retirou o ZIP temporário ao sair. A hora do diretório é uma
    # estimativa do fim do processo, nunca o minuto exato consultado no banco.
    if RUNTIME.is_symlink() or not RUNTIME.is_dir() or not MODULE.is_file():
        raise Stop("Sem referência da rodada anterior em /run. Não escolher uma janela nova.")
    same(MODULE, (SOURCE / "health.py").read_bytes())
    stamp = RUNTIME.stat()
    finished = int(stamp.st_mtime)
    if (stamp.st_uid or stamp.st_mode & 0o022 or stamp.st_mtime_ns <= MODULE.stat().st_mtime_ns
            or finished > time.time() or any(p != MODULE for p in RUNTIME.iterdir())):
        raise Stop("Referência temporal de /run inconclusiva. Preserve os registros do piloto.")
    # A tarefa transitória tinha RuntimeMaxSec=120 e timeout externo de 140s.
    earliest = max(finished - 140, int(MODULE.stat().st_mtime))
    if earliest > finished:
        raise Stop("Horários da preparação e primeira rodada inconsistentes.")
    try:
        output = DOCTOR["command"](
            "journalctl", "--no-pager", "-b", "_PID=1", "--since=@" + str(earliest),
            "--until=@" + str(finished + 1), "--output=short-unix",
            "--grep=/run/orbyflow-pilot-soc/[^ ]+[.]zip")
        matches = [int(float(line.split()[0])) for line in output.splitlines()
                   if "/run/orbyflow-pilot-soc/" in line and " -IBu " in line]
        if len(matches) == 1 and earliest <= matches[0] <= finished:
            earliest = matches[0]
            print("Início estimado pelo journal e fim pela retirada do ZIP.", flush=True)
        else:
            print("Sem início único no journal. Intervalo estimado pelo diretório do piloto.", flush=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Sem início no journal. Intervalo estimado pelo diretório do piloto.", flush=True)
    return earliest, finished


def review(rule_id, relative=False):
    if rule_id is not None and rule_id <= 0:
        raise Stop("Identificador de regra inválido.")
    start, stop = previous_run()
    DOCTOR["report"]("Saúde", DOCTOR["health_alerts"])
    DOCTOR["report"]("Filtros", DOCTOR["filters"])
    DOCTOR["report"]("Histórico", DOCTOR["filter_history"])
    # Sem preflight de escrita, recarga, trava em arquivo ou execução da unidade instalada.
    try:
        mode = ("--review-all",) if rule_id is None else ("--review-rule", str(rule_id))
        if relative:
            mode = ("--review-relative",)
        cycle((*mode, str(start), str(stop)))
    except subprocess.CalledProcessError:
        raise Stop("Revisão não concluída. Não execute --first-cycle novamente.") from None
    if int(RUNTIME.stat().st_mtime) != stop:
        raise Stop("O diretório mudou durante a conferência. Resultado inconclusivo.")


def cycle(review_args=()):
    # O usuário orbymon não precisa de acesso à cópia privada em /root.
    # A revisão não pode atualizar o mtime usado como referência da rodada anterior.
    with tempfile.NamedTemporaryFile(dir="/run" if review_args else RUNTIME, suffix=".zip") as bundle:
        with zipfile.ZipFile(bundle, "w") as archive:
            for file in SOURCE.rglob("*.py"):
                if file.is_symlink():
                    raise Stop("Link inesperado no código do piloto.")
                archive.write(file, str(file.relative_to(SOURCE.parent)))
        bundle.flush()
        os.fchown(bundle.fileno(), 0, grp.getgrnam("orbymon").gr_gid)
        os.fchmod(bundle.fileno(), 0o640)
        program = b"import sys\nsys.path.insert(0, sys.argv[1])\n" + (HERE / "pilot-filter-cycle.py").read_bytes()
        subprocess.run([
            "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
            "-p", "User=orbymon", "-p", "Group=orbymon", "-p", "WorkingDirectory=/opt/orbymon",
            "-p", "EnvironmentFile=/etc/orbymon/pipeline.env", "-p", "RuntimeMaxSec=120",
            "-p", "Nice=10", "-p", "IOSchedulingClass=idle", "-p", "NoNewPrivileges=yes",
            "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes",
            "-p", "IPAddressDeny=any", "-p", "IPAddressAllow=localhost",
            "/opt/orbymon/.venv/bin/python", "-IBu", "-", bundle.name, *(review_args or ("--first-cycle",)),
        ], input=program, check=True, timeout=140)


OBSERVER = "orbyflow-soc-observer.service"


def observer():
    # LoadCredential copia o ZIP antes do retorno de Type=exec. O arquivo de origem é temporário.
    with tempfile.NamedTemporaryFile(dir="/run") as bundle:
        with zipfile.ZipFile(bundle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for file in SOURCE.rglob("*.py"):
                if file.is_symlink():
                    raise Stop("Link inesperado no código do piloto.")
                archive.write(file, str(file.relative_to(SOURCE.parent)))
            archive.write(HERE / "pilot-soc-observer.py", "__main__.py")
        bundle.flush()
        if bundle.tell() >= 1024 * 1024:
            raise Stop("Pacote maior que o limite de credenciais do systemd.")
        subprocess.run([
            "systemd-run", "--collect", "--unit=" + OBSERVER, "-p", "Type=exec",
            "-p", "LoadCredential=pilot.pyz:" + bundle.name,
            "-p", "User=orbymon", "-p", "Group=orbymon", "-p", "WorkingDirectory=/opt/orbymon",
            "-p", "EnvironmentFile=/etc/orbymon/pipeline.env", "-p", "RuntimeMaxSec=8d",
            "-p", "Nice=10", "-p", "IOSchedulingClass=idle", "-p", "NoNewPrivileges=yes",
            "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "PrivateTmp=yes",
            "-p", "IPAddressDeny=any", "-p", "IPAddressAllow=localhost", "-p", "MemoryMax=384M",
            "/opt/orbymon/.venv/bin/python", "-IBu", "-c",
            "import os,runpy;runpy.run_path(os.environ['CREDENTIALS_DIRECTORY']+'/pilot.pyz',run_name='__main__')"
        ], check=True, timeout=30)
    print("Observador temporário iniciado. Confirme o primeiro ciclo no journal.")


def verify():
    result = DOCTOR["sql"]("""SELECT COUNT(DISTINCT r.id),COUNT(*),COUNT(DISTINCT s.last_bucket)
        FROM orby_filter_rules r JOIN orby_filter_rule_state s ON r.id=s.rule_id
        JOIN orby_filter_rule_samples a ON a.rule_id=r.id
        WHERE r.enabled=1 AND s.last_error='' AND s.status='normal' AND a.matched=0
        AND s.last_bucket BETWEEN UTC_TIMESTAMP()-INTERVAL 10 MINUTE AND UTC_TIMESTAMP()
        AND a.bucket_utc BETWEEN s.last_bucket-INTERVAL 4 MINUTE AND s.last_bucket""")
    if result.split() != ["18", "90", "1"]:
        raise Stop("Gravação não confirmada. Confira os dados antes de qualquer nova execução.")
    print("Conferência em conexão nova: 18 regras, 90 amostras e fim de janela comum.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("check", "prepare", "first-cycle", "rollback", "observe"):
        mode.add_argument("--" + name, dest="action", action="store_const", const=name)
    mode.add_argument("--review-relative", action="store_true", help="reconstruir referências nos arquivos locais")
    mode.add_argument("--review-all", action="store_true", help="comparar todas as regras sem gravar")
    mode.add_argument("--review-rule", metavar="ID", type=int, help="reconstruir a rodada anterior sem gravar")
    args = parser.parse_args()
    if os.geteuid():
        parser.error("Execute como root.")
    if args.review_relative or args.review_all or args.review_rule is not None:
        review(args.review_rule, args.review_relative)
        return
    if args.action == "check":
        preflight()
        print("Saúde temporária ativa." if prepared() else "Saúde original.")
        check_empty()
        return
    with open("/run/orbyflow-pilot-soc.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action in ("observe", "first-cycle", "rollback") and ctl(
                "list-units", "--no-legend", "--state=active,activating,deactivating", OBSERVER).strip():
            raise Stop("Observador em andamento. Preserve a execução atual.")
        if args.action == "rollback":
            rollback()
            return
        preflight()
        check_empty()
        if args.action == "observe":
            observer()
            return
        if args.action == "prepare":
            prepare()
            return
        if not prepared():
            raise Stop("Prepare a saúde antes da primeira rodada.")
        wait_for_health()
        preflight()
        if not prepared():
            raise Stop("A preparação foi removida.")
        cycle()
        verify()


if __name__ == "__main__":
    try:
        main()
    except Stop as exc:
        sys.exit("Piloto interrompido. " + str(exc))
    except Exception as exc:
        sys.exit(f"Piloto interrompido ({type(exc).__name__}). Confira a saúde e as amostras antes de repetir.")
