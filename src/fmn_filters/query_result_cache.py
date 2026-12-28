import os
import sys
import time
import stat
import hashlib
import fcntl
import tempfile
from pathlib import Path

from .nfdump_compat import reader_identity

SOURCE = "/var/lib/orbymon/flows/huawei/"
TTL = 300
MAX_BYTES = 128 * 1024 * 1024
MAX_ITEM = 2 * 1024 * 1024
MAX_FILES = 512
MIN_AGE = 120

def directory():
    return Path(os.environ["ORBYMON_QUERY_CACHE_DIR"])

def signature(path):
    st = os.stat(path, follow_symlinks=False)
    return (
        st.st_dev, st.st_ino, st.st_size,
        st.st_mtime_ns, st.st_ctime_ns
    )

def trace(event):
    if os.environ.get("ORBYMON_QUERY_CACHE_TRACE") == "1":
        try:
            print("RESULT_CACHE=" + event,
                  file=sys.stderr, flush=True)
        except OSError:
            pass

def key(args, binary, env):
    try:
        if len(args) < 9 or args[0] != "-R":
            return None

        value = args[1]

        if not value.startswith(SOURCE):
            return None

        first, last = value[len(SOURCE):].split(":")

        def valid(name):
            return (
                name.startswith("nfcapd.20")
                and len(name) == 21
                and name[7:].isdigit()
            )

        if not valid(first) or not valid(last):
            return None

        if first > last:
            return None

        options = args[2:-1]

        if len(options) % 2:
            return None

        flags = options[::2]

        if len(flags) != len(set(flags)):
            return None

        if not set(flags) <= {"-o", "-s", "-n", "-A", "-t"}:
            return None

        opts = dict(zip(flags, options[1::2]))

        if not {"-o", "-s", "-n"} <= opts.keys():
            return None

        if not (
            opts["-o"] == "csv"
            or opts["-o"].startswith("csv:")
        ):
            return None

        files = []
        now = time.time()

        with os.scandir(SOURCE) as entries:
            for entry in entries:

                if not first <= entry.name <= last:
                    continue

                if not valid(entry.name):
                    return None

                st = entry.stat(follow_symlinks=False)

                if not stat.S_ISREG(st.st_mode):
                    return None

                if now - st.st_mtime < MIN_AGE:
                    return None

                files.append((
                    entry.name, st.st_dev, st.st_ino,
                    st.st_size, st.st_mtime_ns,
                    st.st_ctime_ns
                ))

        files.sort()

        if not files:
            return None

        if files[0][0] != first or files[-1][0] != last:
            return None

        identity = [
            "orbyflow-l2-v2",
            list(args),
            binary,
            reader_identity(binary),
            sorted(env.items()),
            files
        ]

        if env.get("NFGEODB"):
            identity.append(signature(env["NFGEODB"]))

        return hashlib.sha256(
            repr(identity).encode()
        ).hexdigest()

    except (OSError, ValueError, TypeError, IndexError):
        return None

def read(cache_key):
    try:
        path = directory() / (cache_key + ".out")
        st = path.stat()

        if (
            st.st_size > MAX_ITEM
            or not 0 <= time.time() - st.st_mtime <= TTL
        ):
            trace("MISS")
            return None

        with path.open("rb") as f:
            raw = f.read(MAX_ITEM + 1)

        if len(raw) > MAX_ITEM:
            return None

        result = raw.decode("utf-8")
        trace("HIT")
        return result

    except (OSError, UnicodeError):
        trace("MISS")
        return None

def store(cache_key, result):
    temporary = None

    try:
        raw = result.encode("utf-8")

        if not raw or len(raw) > MAX_ITEM:
            return

        # Somente resultados CSV.
        if "," not in result.splitlines()[0]:
            return

        folder = directory()

        with (folder / ".lock").open("a") as lock:

            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

            now = time.time()
            entries = []

            for path in folder.glob(".tmp-*"):
                path.unlink(missing_ok=True)

            for path in folder.glob("*.out"):
                st = path.stat()

                if now - st.st_mtime > TTL:
                    path.unlink(missing_ok=True)
                else:
                    entries.append((
                        st.st_mtime, st.st_size, path
                    ))

            entries.sort()
            total = sum(item[1] for item in entries)

            while entries and (
                total + len(raw) > MAX_BYTES
                or len(entries) >= MAX_FILES
            ):
                _, size, path = entries.pop(0)
                path.unlink(missing_ok=True)
                total -= size

            with tempfile.NamedTemporaryFile(
                dir=folder,
                prefix=".tmp-",
                delete=False
            ) as f:
                temporary = Path(f.name)
                f.write(raw)

            os.replace(
                temporary,
                folder / (cache_key + ".out")
            )

            trace("STORE")

    except (OSError, UnicodeError):
        pass

    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
