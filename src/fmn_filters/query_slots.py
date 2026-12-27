import os
import time
import fcntl

from pathlib import Path
from contextlib import contextmanager

SLOTS = 2
MAX_WAIT = 2.0

class SlotUnavailable(RuntimeError):
    pass

@contextmanager
def acquire(timeout):

    folder = os.environ.get(
        "ORBYMON_QUERY_SLOTS_DIR"
    )

    if not folder:
        yield timeout
        return

    folder = Path(folder)

    deadline = time.monotonic() + timeout
    wait_until = min(
        deadline,
        time.monotonic() + MAX_WAIT
    )

    lock = None

    while lock is None:

        for i in range(SLOTS):

            try:
                candidate = (
                    folder / f".slot-{i}.lock"
                ).open("a")

            except OSError as exc:
                raise SlotUnavailable(
                    "Diretorio de slots indisponivel"
                ) from exc

            try:
                fcntl.flock(
                    candidate,
                    fcntl.LOCK_EX | fcntl.LOCK_NB
                )

            except BlockingIOError:
                candidate.close()
                continue

            except OSError as exc:
                candidate.close()

                raise SlotUnavailable(
                    "Falha ao adquirir slot"
                ) from exc

            lock = candidate
            break

        if lock is not None:
            break

        remaining = wait_until - time.monotonic()

        if remaining <= 0:
            raise SlotUnavailable(
                "Consultas simultaneas no limite. "
                "Tente novamente em instantes."
            )

        time.sleep(min(0.05, remaining))

    try:
        remaining = deadline - time.monotonic()

        if remaining <= 0:
            raise SlotUnavailable(
                "Tempo disponivel para consulta esgotado"
            )

        yield remaining

    finally:
        lock.close()
