"""IF-MIB read-only. Credenciais fora do argv e do cache."""
from datetime import datetime, timezone, timedelta
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import fcntl

ROOT = Path("/var/lib/orbymon/admin")
MAX_DEVICES = 8
OIDS = {"name": ".1.3.6.1.2.1.31.1.1.1.1", "descr": ".1.3.6.1.2.1.2.2.1.2",
        "alias": ".1.3.6.1.2.1.31.1.1.1.18", "status": ".1.3.6.1.2.1.2.2.1.8"}
TOKEN = re.compile(r"[^\s\x00-\x1f\x7f\\\"'#]{1,128}")

def read(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default

def write(path, value):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".snmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(value, fh, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def validate(form, old=None):
    old = old or {}
    name = form.get("name", "").strip()
    address = ipaddress.ip_address(form.get("address", "").strip())
    if not name or len(name) > 80 or address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local:
        raise ValueError("Nome ou IP de gerência inválido")
    version = form.get("version")
    if version not in ("2c", "3"):
        raise ValueError("Versão SNMP inválida")
    d = dict(name=name, address=str(address), version=version)
    keys = ("community",) if version == "2c" else ("username", "auth", "privacy")
    for key in keys:
        value = form.get(key) or (old.get(key, "") if old.get("version") == version and old.get("address") == str(address) else "")
        if not TOKEN.fullmatch(value) or key in ("auth", "privacy") and len(value) < 8:
            raise ValueError("Credencial SNMP inválida (sem espaços ou caracteres de configuração; v3 mínimo 8 para senhas)")
        d[key] = value
    return d

def walk(device, probe_index=None):
    address = ipaddress.ip_address(device["address"])
    target = "udp6:[" + str(address) + "]:161" if address.version == 6 else "udp:" + str(address) + ":161"
    with tempfile.TemporaryDirectory(prefix="orbymon-snmp-") as tmp:
        config = Path(tmp) / "snmp.conf"
        if device["version"] == "2c":
            lines = ["defVersion 2c", "defCommunity " + device["community"]]
        else:
            lines = ["defVersion 3", "defSecurityName " + device["username"], "defSecurityLevel authPriv",
                     "defAuthType SHA", "defPrivType AES", "defAuthPassphrase " + device["auth"],
                     "defPrivPassphrase " + device["privacy"]]
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        config.chmod(0o600)
        env = {**os.environ, "SNMPCONFPATH": tmp, "HOME": tmp, "LC_ALL": "C"}
        rows = {}
        selected = OIDS if probe_index is None else {"name": OIDS["name"]}
        for key, oid in selected.items():
            command = "/usr/bin/snmpbulkwalk" if probe_index is None else "/usr/bin/snmpget"
            target_oid = oid if probe_index is None else oid + "." + str(probe_index)
            p = subprocess.run([command, "-v" + device["version"], "-On", "-Oe", "-t", "2", "-r", "0", target, target_oid],
                               env=env, capture_output=True, text=True, timeout=25 if probe_index is None else 5)
            if p.returncode:
                raise RuntimeError("Consulta SNMP falhou")
            for line in p.stdout.splitlines():
                m = re.fullmatch(re.escape(oid) + r"\.(\d+)\s+=\s+(?:STRING|INTEGER|Hex-STRING):\s*(.*)", line)
                if m:
                    idx, value = m.groups()
                    if 0 < int(idx) < 4294967296:
                        rows.setdefault(idx, {})[key] = value.strip('"')[:256]
            if len(rows) > 20000:
                raise RuntimeError("Limite de interfaces excedido")
        rows = {idx:r for idx,r in rows.items() if r.get("name") or r.get("descr")}
        if not rows:
            raise RuntimeError("IF-MIB sem interfaces")
        return rows

def refresh(root=ROOT):
    with (root / "snmp-refresh.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        cfg = read(root / "snmp-devices.json", {"devices": {}, "bound": ""})
        cache = read(root / "snmp-cache.json", {})
        result = {}
        for key, device in cfg["devices"].items():
            fingerprint = [device["address"], device["version"]]
            try:
                result[key] = {"identity": fingerprint, "at": datetime.now(timezone.utc).isoformat(),
                               "rows": walk(device), "error": ""}
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                old = cache.get(key, {})
                result[key] = {**(old if old.get("identity") == fingerprint else {}), "identity": fingerprint,
                               "error": "Falha na consulta IF-MIB; confira SNMP e ACL"}
        write(root / "snmp-cache.json", result)

def bound_names(root=ROOT):
    cfg = read(root / "snmp-devices.json", {"devices": {}, "bound": ""})
    key = cfg.get("bound", "")
    device = cfg["devices"].get(key)
    cache = read(root / "snmp-cache.json", {}).get(key, {})
    if not device or cache.get("identity") != [device["address"], device["version"]] or cache.get("error"):
        return {}
    try:
        if datetime.now(timezone.utc) - datetime.fromisoformat(cache["at"]) > timedelta(minutes=15):
            return {}
    except (KeyError, ValueError):
        return {}
    return {int(idx): (r.get("name") or r.get("descr"), r.get("alias", "")) for idx,r in cache.get("rows", {}).items()}

def sync_grafana(root=ROOT, store=None):
    """Exporta mapeamento confirmado ao catalogo usado pelos dashboards."""
    names = bound_names(root)
    if not names:
        print("SNMP: sem associação válida; catálogo Grafana não alterado", flush=True)
        return 0
    if store is None:
        from .db import Store
        store = Store()
    from ..interface_names import validated
    for idx, (name, alias) in sorted(names.items()):
        label = (alias + " — " + name if alias else name)[:128]
        idx, label = validated(idx, label)
        store.upsert_interface(idx, label)
    print("SNMP: %d interfaces sincronizadas no MariaDB" % len(names), flush=True)
    return len(names)

if __name__ == "__main__":
    refresh()
    sync_grafana()
