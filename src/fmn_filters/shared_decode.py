"""Reutiliza JSON de arquivos fechados, sem alterar a ingestao."""

import os
import json
import time
import fcntl
import hashlib
import shutil
import tempfile
from pathlib import Path

ROOT = Path("/run/orbyflow-decode")
SOURCE = Path("/var/lib/orbymon/flows/huawei")

MAX_BYTES = 96 * 1024**2
MAX_ENTRY = 16 * 1024**2
TTL = 300


def parse(output):
    records = (
        []
        if "No matching flows" in output and output.startswith("[")
        else json.loads(output)
    )

    if not isinstance(records, list):
        raise ValueError("Saida nfdump nao e uma lista JSON")

    return records


def identity(st):
    return (
        st.st_dev, st.st_ino, st.st_size,
        st.st_mtime_ns, st.st_ctime_ns
    )


def trace(status, path):
    if os.environ.get("ORBYMON_DECODE_TRACE") == "1":
        print(
            f"SHARED_DECODE={status} file={path.name}",
            flush=True
        )


def memory_available():
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def prepare_space(required):
    now = time.time()
    entries = []

    for p in ROOT.glob("*.json"):
        try:
            st = p.stat()

            if now - st.st_mtime > TTL:
                p.unlink()
            else:
                entries.append((st.st_mtime, st.st_size, p))
        except OSError:
            continue

    total = sum(x[1] for x in entries)

    for _, size, p in sorted(entries):
        if total + required <= MAX_BYTES:
            break
        p.unlink()
        total -= size

    return (
        total + required <= MAX_BYTES
        and shutil.disk_usage(ROOT).free > required + 32*1024**2
        and memory_available() > 2*1024**3
    )


def read_records(path, before, env, fetch):

    if env.get("ORBYMON_SHARED_DECODE") != "1":
        return parse(fetch())

    try:
        path = path.resolve()

        if path.parent != SOURCE:
            return parse(fetch())

        if not path.name.startswith("nfcapd.20"):
            return parse(fetch())

        age = time.time() - before.st_mtime

        if not 45 <= age <= TTL:
            return parse(fetch())

        binary = shutil.which("nfdump", path=env.get("PATH"))

        if not binary:
            return parse(fetch())

        binary = Path(binary).resolve()

        config = sorted(
            (k, v) for k, v in env.items()
            if k.startswith(("NFDUMP", "NFGEODB"))
            or k in ("HOME", "XDG_CONFIG_HOME", "TZ")
        )

        key = hashlib.sha256(
            repr((
                str(path), identity(before),
                str(binary), identity(binary.stat()),
                config
            )).encode()
        ).hexdigest()

        target = ROOT / (key + ".json")
        lock = (ROOT / ".lock").open("a")

    except OSError:
        return parse(fetch())

    with lock:
        deadline = time.monotonic() + 2

        while True:
            try:
                fcntl.flock(
                    lock.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB
                )
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return parse(fetch())
                time.sleep(.05)
            except OSError:
                return parse(fetch())

        try:
            st = target.stat()

            if (
                0 < st.st_size <= MAX_ENTRY
                and time.time() - st.st_mtime <= TTL
                and identity(path.stat()) == identity(before)
            ):
                records = parse(target.read_text())
                trace("HIT", path)
                return records

        except (OSError, ValueError):
            pass

        output = fetch()
        records = parse(output)

        trace("MISS", path)

        # Nunca reutiliza resultados vazios ou arquivos alterados.
        if not records:
            return records

        tmp = None

        try:
            payload = output.encode()

            if len(payload) > MAX_ENTRY:
                return records

            if identity(path.stat()) != identity(before):
                return records

            if not prepare_space(len(payload)):
                return records

            with tempfile.NamedTemporaryFile(
                dir=ROOT, prefix=".decode-", delete=False
            ) as f:
                tmp = Path(f.name)
                f.write(payload)

            os.replace(tmp, target)

        except OSError:
            pass

        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

        return records
