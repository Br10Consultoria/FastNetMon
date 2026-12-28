#!/usr/bin/env python3
"""Piloto OrbyFlow. Ajusta somente o timer de correlação 6h/24h do perfil certificado."""
import argparse
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile

UNIT = "orbymon-behavior-long.timer"
TARGET = Path("/etc/systemd/system") / UNIT
BACKUP = Path("/root/orbyflow-behavior-long-1340.timer.bak")
OLD = "227f5ebeefb2fb2a85d1615a6fb76ad12fd19f6f7f2fec0dab079a8668bf673b"
NEW = "9ef721c470a8d927a741fdbff754f6dabdcb4f7356bcf9d9b81d671e5a3d9745"
BEFORE = "*-*-* *:13:40"
AFTER = "*-*-* *:18:00 UTC"

# Executar o código já instalado como usuário do pipeline. O último snapshot
# serve para o diagnóstico. Nunca recuar o relógio da execução automática.
PREFLIGHT = """
import sys
sys.path.insert(0, '/opt/orbymon/src')
from fmn_filters.mysql_sink import connection_from_env
from fmn_filters.behavior_long import run, end_hour
with connection_from_env(read_timeout=30) as db:
    with db.cursor() as cur:
        cur.execute('START TRANSACTION READ ONLY')
        cur.execute('SELECT MAX(bucket_end) FROM orby_behavior_snapshots')
        end = cur.fetchone()[0]
        if end is None:
            sys.exit('Sem snapshots horários.')
        cur.execute('SELECT bucket_end,horizon,state,available,checked_at FROM orby_behavior_long_windows '
                    'ORDER BY bucket_end DESC,horizon LIMIT 4')
        for at, hours, state, count, checked in cur.fetchall():
            print(f'Gravado UTC {at} {hours}h {state} {count}/{hours} em {checked}')
    rows = run(db, end=end, dry_run=True)
    states = {h: (s, n) for h, s, n, _ in rows}
    if states.get(6) != ('complete', 6):
        sys.exit('A última janela de 6h ainda não está completa.')
    if end != end_hour():
        sys.exit('O produtor ainda não fechou a hora esperada. Confira novamente após HH:18 UTC.')
    if states[24][0] not in ('warming', 'complete'):
        sys.exit('Revisar a cobertura ou política de 24h.')
"""


def check_history():
    subprocess.run([
        "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
        "-p", "User=orbymon", "-p", "Group=orbymon", "-p", "Nice=10",
        "-p", "WorkingDirectory=/opt/orbymon", "-p", "RuntimeMaxSec=120",
        "-p", "EnvironmentFile=/etc/orbymon/pipeline.env", "-p", "NoNewPrivileges=yes",
        "/opt/orbymon/.venv/bin/python", "-IBu", "-c", PREFLIGHT,
    ], check=True, timeout=135)


def ctl(*args):
    return subprocess.run(["systemctl", "--no-pager", *args], text=True, stdout=subprocess.PIPE,
                          check=True, timeout=45).stdout


def properties(unit):
    fields = "ActiveState,UnitFileState,FragmentPath,DropInPaths,TimersCalendar,NeedDaemonReload,NextElapseUSecRealtime"
    return dict(line.split("=", 1) for line in ctl("show", unit, "--property=" + fields).splitlines() if "=" in line)


def verify_calendar(unit, expected):
    props = properties(unit)
    calendar = props.get("TimersCalendar", "")
    if (props.get("ActiveState") != "active" or props.get("UnitFileState") != "enabled"
            or props.get("NeedDaemonReload") != "no" or calendar.count("OnCalendar=") != 1
            or f"OnCalendar={expected} " not in calendar):
        raise ValueError(f"Estado ou horário inesperado em {unit}. Confira systemctl show.")
    if unit == UNIT and (props.get("FragmentPath") != str(TARGET) or props.get("DropInPaths")):
        raise ValueError("Unidade local personalizada. Preservada.")
    print(f"{unit}  {expected}  próxima execução {props.get('NextElapseUSecRealtime', '')}")


def read_known(path, allowed):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Arquivo ausente, link ou máscara em {path}")
    data = path.read_bytes()
    if sha256(data).hexdigest() not in allowed:
        raise ValueError(f"Arquivo diferente do esperado em {path}. Preservado.")
    return data


def replace_timer(data, calendar):
    with tempfile.NamedTemporaryFile(dir=TARGET.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, TARGET)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    ctl("daemon-reload")
    ctl("restart", UNIT)
    verify_calendar(UNIT, calendar)


def execute(mode):
    if mode == "check":
        check_history()
    original = read_known(TARGET, {OLD, NEW})
    current = BEFORE if sha256(original).hexdigest() == OLD else AFTER
    verify_calendar(UNIT, current)
    if mode == "check":
        verify_calendar("orbymon-behavior-watch.timer", "*-*-* *:14:00 UTC")
        return
    desired = AFTER if mode == "apply" else BEFORE
    if current == desired:
        print("Horário já configurado. Nenhuma alteração.")
        return
    if mode == "apply":
        verify_calendar("orbymon-behavior-watch.timer", "*-*-* *:14:00 UTC")
        check_history()
        data = original.replace(BEFORE.encode(), AFTER.encode())
        if sha256(data).hexdigest() != NEW:
            raise ValueError("O resultado difere da versão homologada.")
        if not BACKUP.exists():
            with BACKUP.open("xb") as out:
                out.write(original)
                out.flush()
                os.fsync(out.fileno())
        read_known(BACKUP, {OLD})
        print("Cópia anterior em", BACKUP)
    else:
        data = read_known(BACKUP, {OLD})
    verify_calendar(UNIT, current)
    if read_known(TARGET, {OLD, NEW}) != original:
        raise ValueError("O timer mudou durante a verificação.")
    try:
        replace_timer(data, desired)
    except (Exception, KeyboardInterrupt):
        print("Falha na mudança. Tentando restaurar a agenda anterior.", file=sys.stderr)
        try:
            read_known(TARGET, {OLD, NEW})
            replace_timer(original, current)
        except Exception:
            print(f"Reversão não confirmada. Confira {TARGET} e {BACKUP}.", file=sys.stderr)
            raise
        print("Agenda anterior restaurada.", file=sys.stderr)
        raise
    print("Agenda aplicada. Confirme os resultados gravados após a próxima execução.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    flags = parser.add_mutually_exclusive_group()
    for option in ("check", "apply", "rollback"):
        flags.add_argument("--" + option, dest="mode", action="store_const", const=option)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Execute como root no piloto.")
    os.umask(0o077)
    with open("/run/orbyflow-behavior-timer.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        execute(args.mode or "check")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Piloto interrompido ({type(exc).__name__}). " +
                 (str(exc) if isinstance(exc, ValueError) else "Confira o estado do timer e os avisos acima."))
