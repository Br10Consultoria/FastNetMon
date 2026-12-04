"""Read-only rendering of bounded private NAT security results."""
from datetime import datetime,timezone
from zoneinfo import ZoneInfo
from pathlib import Path
import json,re
# Import labels only; no credentials or data source access.
from ..mikrotik_security import LABELS
ROOT=Path("/var/lib/orbymon/nat-security")
NAME=re.compile(r"20\d{6}T\d{4}Z\.json")
def fmt(ms):
    return datetime.fromtimestamp(int(ms)/1000,timezone.utc).astimezone(ZoneInfo("America/Bahia")).isoformat(timespec="milliseconds")
def read(selected="",kind="all",folder=ROOT):
    if kind!="all" and kind not in LABELS: raise ValueError("Categoria inválida.")
    names=sorted((p.name for p in Path(folder).glob("*.json") if NAME.fullmatch(p.name) and p.is_file() and not p.is_symlink()),reverse=True)[:144]
    if not names:
        if selected: raise ValueError("Janela não disponível.")
        return [],"",None
    selected=selected or names[0]
    if selected not in names: raise ValueError("Janela não disponível.")
    path=Path(folder)/selected
    if path.stat().st_size>16*1024**2: raise ValueError("Resultado acima do limite de exibição.")
    out=json.loads(path.read_text())
    findings=out["findings"]
    out["counts"]={k:sum(f["kind"]==k for f in findings) for k in LABELS}
    filtered=[f for f in findings if kind=="all" or f["kind"]==kind]
    out["total_filtered"]=len(filtered)
    out["findings"]=filtered[:200]
    return names,selected,out
