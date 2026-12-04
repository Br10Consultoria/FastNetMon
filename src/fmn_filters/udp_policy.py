"""Conservative, independent UDP calibration."""
import json
from pathlib import Path
PATH=Path("/etc/orbymon/managed/udp-policy.json")
PORTS=(69,111,137,138,161,162,389,623,1434,1900,3702,5353,5355,5683,11211)
DEFAULT=dict(horizontal_min=12,vertical_min=6,ports=list(PORTS))
# Common request/response services excluded from automatic pattern detection.
EXCLUDED={53,123,443}
def validate(raw):
    if not isinstance(raw,dict): raise ValueError("Política UDP inválida")
    out={}
    for key,lo in (("horizontal_min",8),("vertical_min",4)):
        v=raw.get(key,DEFAULT[key])
        if type(v) is not int or not lo<=v<=200: raise ValueError(key+": entre "+str(lo)+" e 200")
        out[key]=v
    p=raw.get("ports",DEFAULT["ports"])
    if not isinstance(p,list) or not 1<=len(p)<=64 or any(type(x) is not int or not 1<=x<=65535 or x in EXCLUDED for x in p):
        raise ValueError("Informe 1–64 portas UDP válidas; 53, 123 e 443 ficam na investigação manual")
    out["ports"]=sorted(set(p))
    if out["vertical_min"]>len(out["ports"]): raise ValueError("Limite vertical maior que a quantidade de portas selecionadas")
    return out
def load(path=PATH):
    try: return validate(json.loads(Path(path).read_text(encoding="utf-8")))
    except FileNotFoundError: return validate({})
