#!/usr/bin/env python3
"""Preserva configuração MaxMind sem imprimir credenciais."""
import argparse
import os
from pathlib import Path
import re
import stat
import tempfile

def valid(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
            return False
        values = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            fields = line.split("#", 1)[0].split()
            if fields:
                if fields[0] in ("AccountID", "LicenseKey", "EditionIDs") and fields[0] in values:
                    return False
                values[fields[0]] = fields[1:]
        account = values.get("AccountID", [])
        key = values.get("LicenseKey", [])
        return (len(account) == len(key) == 1 and bool(re.fullmatch(r"[1-9][0-9]*", account[0]))
                and bool(re.fullmatch(r"[A-Za-z0-9_-]{10,256}", key[0]))
                and not key[0].upper().startswith(("YOUR_", "SUA_", "SEU_"))
                and {"GeoLite2-ASN","GeoLite2-City"} <= set(values.get("EditionIDs", [])))
    except (OSError, UnicodeError):
        return False

def copy_private(source, dest):
    if not valid(source):
        raise ValueError("Configuração MaxMind inválida")
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".geoip-config-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(source.read_bytes())
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def recover(path):
    if valid(path):
        os.chmod(path, 0o600)
        return "atual"
    for backup in (path.with_name(path.name+".orbyflow-preserved"), path.with_name(path.name+".dpkg-old")):
        if valid(backup):
            copy_private(backup, path)
            os.chmod(backup, 0o600)
            return backup.name
    return None

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action", choices=("check","recover","preserve"))
    p.add_argument("--file",type=Path,default=Path("/etc/GeoIP.conf"))
    a=p.parse_args()
    if a.action=="check":
        return 0 if valid(a.file) else 1
    found=recover(a.file)
    if not found:
        print("MaxMind: configuração válida não encontrada.")
        return 1
    if a.action=="preserve":
        copy_private(a.file,a.file.with_name(a.file.name+".orbyflow-preserved"))
    print("MaxMind: configuração válida ("+found+").")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
