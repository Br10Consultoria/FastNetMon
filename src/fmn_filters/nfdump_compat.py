"""Seleção do leitor e diferenças de CLI. Nunca altera o coletor."""
from functools import lru_cache
import os
import re
import shutil
import subprocess


class QueryError(ValueError):
    pass


def resolve_nfdump(configured=None):
    configured = os.environ.get("ORBYMON_NFDUMP") if configured is None else configured
    if configured:
        return shutil.which(configured) or configured
    for candidate in ("/usr/local/bin/nfdump", "/usr/bin/nfdump"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("nfdump") or "/usr/bin/nfdump"


def reader_identity(binary):
    # Seguir links para invalidar inclusive uma troca do alvo no mesmo caminho.
    st = os.stat(binary)
    return (os.path.realpath(binary), st.st_dev, st.st_ino, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


@lru_cache(maxsize=8)
def _version(identity):
    result = subprocess.run([identity[0], "-V"], capture_output=True, text=True,
                            timeout=5, check=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    match = re.search(r"Version:\s*(\d+)\.(\d+)\.(\d+)", result.stdout + result.stderr)
    if not match:
        raise QueryError("não foi possível identificar a versão do nfdump")
    return tuple(map(int, match.groups()))


def version(binary):
    try:
        return _version(reader_identity(binary))
    except (OSError, subprocess.SubprocessError) as exc:
        raise QueryError(f"falha ao consultar a versão de {binary}") from exc


def flow_window(binary, start, end, expr):
    """UTC. Preserva os limites estritos de -t do leitor 1.7.11."""
    if version(binary) < (1, 8, 0):
        return ["-t", f"{start:%Y/%m/%d.%H:%M:%S}-{end:%Y/%m/%d.%H:%M:%S}"], expr
    # Em 1.8 -t seleciona slots de arquivo, não horários dos registros.
    return [], (f"({expr}) and first seen > {start:%Y-%m-%dT%H:%M:%S} "
                f"and last seen < {end:%Y-%m-%dT%H:%M:%S}")
