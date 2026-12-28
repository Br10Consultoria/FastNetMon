#!/usr/bin/env python3

import os
import re
import stat
import time
import shutil
from pathlib import Path

SOURCE = Path("/var/lib/orbymon/flows/huawei")
CACHE = Path("/run/orbyflow-cache-pilot")

MAX_BYTES = 192 * 1024 * 1024
MAX_AGE = 14400
MIN_AGE = 45
MIN_MEMORY = 2 * 1024 * 1024 * 1024

PATTERN = re.compile(r"nfcapd\.\d{14}$")

# CACHE_SYNC_LOCK
import fcntl

_sync_lock = open(CACHE / ".sync.lock", "a")

try:
    fcntl.flock(
        _sync_lock,
        fcntl.LOCK_EX | fcntl.LOCK_NB
    )
except BlockingIOError:
    print("CACHE: consulta em andamento; ciclo adiado")
    raise SystemExit(0)

# CACHE_ADMIN_ACL
import subprocess

subprocess.run(
    ["setfacl", "-m",
     "u:orbymon-admin:r-x,d:u:orbymon-admin:r-x",
     str(CACHE)],
    check=True
)

subprocess.run(
    ["setfacl", "-m", "u:orbymon-admin:r--",
     str(CACHE / ".sync.lock")],
    check=True
)

now = time.time()

def signature(st):
    return st.st_size, st.st_mtime_ns

def available_memory():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    return 0

candidates = []

for path in SOURCE.iterdir():
    if not PATTERN.fullmatch(path.name):
        continue

    try:
        st = path.lstat()
    except FileNotFoundError:
        continue

    age = now - st.st_mtime

    if (
        stat.S_ISREG(st.st_mode)
        and MIN_AGE <= age <= MAX_AGE
        and st.st_size > 0
    ):
        candidates.append((path, st))

candidates.sort(
    key=lambda item: item[0].name,
    reverse=True
)

selected = {}
total = 0

for path, st in candidates:
    if total + st.st_size > MAX_BYTES:
        break

    selected[path.name] = (path, st)
    total += st.st_size

removed = 0
copied = 0
reused = 0
errors = 0

for path in CACHE.iterdir():
    if path.name.startswith(".copy-"):
        path.unlink()
        continue

    if not PATTERN.fullmatch(path.name):
        continue

    if path.name not in selected:
        path.unlink()
        removed += 1
        continue

    if signature(path.stat()) != signature(
        selected[path.name][1]
    ):
        path.unlink()
        removed += 1

for name, (source, expected) in selected.items():
    target = CACHE / name
    temporary = CACHE / (".copy-" + name)

    if target.exists():
        reused += 1
        continue

    if available_memory() < MIN_MEMORY:
        print("Memoria disponivel baixa; copia suspensa")
        break

    if shutil.disk_usage(CACHE).free < (
        expected.st_size + 32 * 1024 * 1024
    ):
        print("Espaco livre insuficiente; copia suspensa")
        break

    try:
        shutil.copy2(source, temporary)
        subprocess.run(
            ["setfacl", "-m",
             "u:orbymon-admin:r--",
             str(temporary)],
            check=True
        )

        current = source.stat()

        if (
            signature(current) != signature(expected)
            or current.st_ino != expected.st_ino
            or signature(temporary.stat())
               != signature(expected)
        ):
            errors += 1
            continue

        os.replace(temporary, target)
        copied += 1

    except OSError as exc:
        errors += 1
        print(f"AVISO: {name}: {exc}")

    finally:
        temporary.unlink(missing_ok=True)

files = [
    p for p in CACHE.iterdir()
    if PATTERN.fullmatch(p.name)
]

size = sum(p.stat().st_size for p in files)

print(
    f"CACHE: arquivos={len(files)} "
    f"tamanho_mib={size / 1048576:.2f} "
    f"copiados={copied} "
    f"reutilizados={reused} "
    f"removidos={removed} "
    f"erros={errors}",
    flush=True
)
