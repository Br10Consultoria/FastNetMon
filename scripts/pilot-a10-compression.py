#!/usr/bin/env python3
"""Teste de arquivo horário e piloto Gzip 6 isolado na unidade de retenção."""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import gzip
import hashlib
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import tempfile
import time

UNIT = "orbymon-retention.service"
TIMER = "orbymon-retention.timer"
OBS = "orbyflow-soc-observer.service"
FOLDER = Path("/var/log/orbymon/a10nat")
LIVE = Path("/opt/orbymon/scripts/orbymon-retention.sh")
STAGE = Path("/run/orbyflow-a10-gzip6.sh")
DROP = Path("/run/systemd/system/orbymon-retention.service.d/95-orbyflow-gzip6.conf")
BASE = "4f239f0691d5c57108a4c6f7da9b8e6e15988c19da1bb47553e79370dc092826"
UNITS = {"3fc0991f46233405117c0c54f00f52879d7c95bc3c37bd58f13fcb5049559eae",
         "e93ebd90c998ebaf95c86981a2b17dd6a831ecab2ca79e8f4a211852c23969af"}
MIB = 1024**2
TEMP = "/var/tmp"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def ctl(*args):
    return subprocess.check_output(["/usr/bin/systemctl", "--no-pager", *args], env=ENV, text=True).strip()


def prop(unit, key):
    return ctl("show", unit, "-p", key, "--value")


def observer():
    ident = prop(OBS, "InvocationID")
    require(ident and prop(OBS, "ActiveState") == "active", "Observador inativo")
    return ident


def legacy_config():
    return f"[Service]\nBindReadOnlyPaths={STAGE}:{LIVE}\n".encode()


def config():
    return legacy_config() + f"ExecStart=\nExecStart=/usr/bin/bash {LIVE}\n".encode()


def preflight():
    # A prévia apenas lê o arquivo na montagem que será usada pelo serviço.
    command = ["/usr/bin/systemd-run", "--wait", "--collect", "--pipe",
               "-p", f"BindReadOnlyPaths={STAGE}:{LIVE}", "-p", "ProtectSystem=strict",
               "-p", "NoNewPrivileges=true", "-p", "PrivateTmp=true",
               "/usr/bin/python3", "-IB", "-c",
               "import os,sys,pathlib; a,b=map(pathlib.Path,sys.argv[1:]); "
               "a.read_bytes()==b.read_bytes() or sys.exit(42); "
               "os.execl('/usr/bin/bash','bash','-n',str(b))",
               str(STAGE), str(LIVE)]
    print("Prévia systemd: conteúdo e sintaxe, sem executar retenção", flush=True)
    subprocess.run(command, check=True, env=ENV, stdin=subprocess.DEVNULL)


def candidate():
    data = LIVE.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(not LIVE.is_symlink() and digest == BASE and data.count(b"xargs -0 -r gzip -1\n") == 1,
            "Retenção local divergente. SHA256 " + digest)
    return data.replace(b"xargs -0 -r gzip -1\n", b"xargs -0 -r gzip -6\n")


def check():
    unit = Path(prop(UNIT, "FragmentPath"))
    require(unit.is_file() and hashlib.sha256(unit.read_bytes()).hexdigest() in UNITS,
            "Unidade de retenção desconhecida")
    require(prop(TIMER, "ActiveState") == "active" and prop(UNIT, "ActiveState") == "inactive",
            "Confira o timer ou aguarde a retenção terminar")
    require(not prop(UNIT, "DropInPaths") and not prop(UNIT, "BindReadOnlyPaths")
            and prop(UNIT, "NeedDaemonReload") == "no"
            and not os.path.lexists(STAGE) and not os.path.lexists(DROP),
            "Personalização ou piloto já instalado. Consulte verify")
    candidate()


def choose(now):
    for age in range(4, 25):
        date = (now - timedelta(hours=age)).strftime("%Y%m%d%H")
        path = FOLDER / f"nat-events-{date}.tsv.gz"
        if path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 512*MIB:
            print("Arquivo horário UTC", date, flush=True)
            return path
    raise RuntimeError("Sem arquivo gzip elegível entre 4 e 24 horas atrás")


def cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime + time.process_time()


def measure(source, command, tmp):
    source.seek(0)
    start, initial = time.monotonic(), cpu()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=tmp, stderr=subprocess.DEVNULL,
                          env=ENV) as child:
        with child.stdin, gzip.GzipFile(fileobj=source) as raw:
            shutil.copyfileobj(raw, child.stdin, MIB)
        require(child.wait() == 0, "Falha ao compactar")
    elapsed, used = time.monotonic() - start, cpu() - initial
    size = tmp.tell()
    tmp.seek(0)
    source.seek(0)
    decoder = [command[0], "-dc"]
    total = 0
    with gzip.GzipFile(fileobj=source) as raw, subprocess.Popen(
            decoder, stdin=tmp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV) as child:
        with child.stdout:
            while True:
                block = raw.read(MIB)
                require(block == child.stdout.read(MIB), "Conteúdo restaurado divergente")
                if not block:
                    break
                total += len(block)
        require(total and child.wait() == 0, "Restauração incompleta")
    return size, elapsed, used, total


def benchmark(path, gzip6_only=False):
    require(shutil.disk_usage(TEMP).free > 3*1024*MIB, "Pouco espaço em /var/tmp")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        original = os.fstat(src.fileno())
        require(stat.S_ISREG(original.st_mode) and 0 < original.st_size <= 512*MIB, "Arquivo inválido")
        print(f"Original gzip {original.st_size/MIB:.2f} MiB", flush=True)
        results = {}
        for label, command in (("gzip1", ["/usr/bin/gzip", "-1c"]),
                               ("gzip6", ["/usr/bin/gzip", "-6c"]),
                               ("zstd9", ["/usr/bin/zstd", "-q", "-T1", "-9c"])):
            if gzip6_only and label != "gzip6":
                continue
            if not Path(command[0]).is_file() and label == "zstd9":
                print("Zstd indisponível")
                continue
            with tempfile.TemporaryFile(dir=TEMP) as tmp:
                size, elapsed, used, total = measure(src, command, tmp)
            print(f"{label} {size/MIB:.2f} MiB economia={100*(1-size/original.st_size):.2f}% "
                  f"tempo={elapsed:.1f}s CPU={used:.1f}s restaurados={total} bytes OK", flush=True)
            results[label] = size
        current = path.stat()
        require((current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) ==
                (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns),
                "Arquivo mudou durante o ensaio")
        return results["gzip6"] < min(original.st_size, results.get("gzip1", original.st_size))


def publish(path, data, mode):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.link(tmp.name, path)


def verify():
    require(not DROP.is_symlink() and DROP.read_bytes() == config()
            and not STAGE.is_symlink() and STAGE.read_bytes() == candidate()
            and prop(UNIT, "DropInPaths").split() == [str(DROP)]
            and f"argv[]=/usr/bin/bash {LIVE} " in prop(UNIT, "ExecStart")
            and f"{STAGE}:{LIVE}" in prop(UNIT, "BindReadOnlyPaths")
            and prop(UNIT, "NeedDaemonReload") == "no"
            and prop(TIMER, "ActiveState") == "active", "Piloto não confirmado")
    print("Gzip 6 temporário confirmado. Próximo disparo", prop(TIMER, "NextElapseUSecRealtime"))


def rollback():
    require(not DROP.is_symlink() and DROP.read_bytes() in (config(), legacy_config()), "Configuração desconhecida")
    DROP.unlink()
    ctl("daemon-reload")
    require(str(STAGE) not in prop(UNIT, "BindReadOnlyPaths"), "Revisar reversão")
    if STAGE.is_file() and not STAGE.is_symlink() and STAGE.read_bytes() == candidate():
        STAGE.unlink()
    print("Configuração original restaurada para as próximas execuções")


def execute(action, hour=None):
    if action == "rollback":
        return rollback()
    before = observer()
    if action == "verify":
        verify()
    else:
        if action != "bench":
            check()
        now = datetime.now(timezone.utc)
        if action == "resume":
            require(hour is not None and hour <= now - timedelta(hours=3), "Hora UTC inválida ou recente")
            path = FOLDER / hour.strftime("nat-events-%Y%m%d%H.tsv.gz")
            require(path.is_file() and not path.is_symlink(), "Arquivo horário indisponível")
            print("Retomada UTC", hour.strftime("%Y%m%d%H"), "apenas Gzip 6", flush=True)
        else:
            path = choose(now)
        if action in ("bench", "apply", "resume"):
            gain = benchmark(path, gzip6_only=True) if action == "resume" else benchmark(path)
            if action in ("apply", "resume"):
                require(gain, "Sem ganho com Gzip 6. Mantido o original")
                check()
                require(observer() == before, "Observador mudou")
                publish(STAGE, candidate(), 0o600)
                installed = False
                try:
                    subprocess.run(["/usr/bin/bash", "-n", str(STAGE)], env=ENV, check=True)
                    preflight()
                    require(prop(UNIT, "ActiveState") == "inactive" and observer() == before,
                            "Estado mudou durante a prévia")
                    publish(DROP, config(), 0o644)
                    installed = True
                    ctl("daemon-reload")
                    verify()
                    require(observer() == before, "Observador mudou")
                except BaseException:
                    if installed:
                        rollback()
                    else:
                        STAGE.unlink()
                    raise
    require(observer() == before, "Observador mudou")
    print(action, "OK. Observador preservado.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("check", "bench", "apply", "resume", "verify", "rollback"))
    parser.add_argument("--utc", type=lambda s: datetime.strptime(s, "%Y%m%d%H").replace(tzinfo=timezone.utc))
    args = parser.parse_args()
    if (args.action == "resume") != bool(args.utc):
        parser.error("Use resume --utc AAAAMMDDHH para repetir somente o teste Gzip 6")
    try:
        require(os.geteuid() == 0, "Execute como root")
        with open("/run/orbyflow-a10-compression.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action in ("apply", "bench", "resume"):
                resource.setrlimit(resource.RLIMIT_FSIZE, (768*MIB, 768*MIB))
            execute(args.action, args.utc)
    except subprocess.CalledProcessError as exc:
        step = Path(exc.cmd[0]).name
        if step == "systemctl":
            step += " " + " ".join(exc.cmd[2:])
        raise SystemExit(f"Interrompido em {step}, código {exc.returncode}") from None
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
    except (OSError, subprocess.SubprocessError, EOFError, ValueError) as exc:
        raise SystemExit("Interrompido: " + type(exc).__name__) from None
