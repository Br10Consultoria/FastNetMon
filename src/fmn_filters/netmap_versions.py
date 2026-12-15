"""Version reviewed NETMAP mappings without contacting a router.
Activation uses a server UTC timestamp and never rewrites earlier versions.
"""
import json
from datetime import datetime,timezone
from ipaddress import ip_network
from .netmap_lookup import decode_snapshot,FOREVER

TABLE="orbymon_private.orby_netmap_versions"

def utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)

def validate_candidate(obj,pools):
    start,end,rules=decode_snapshot(obj)
    nets=[ip_network(x) for x in pools]
    if not nets: raise ValueError("Configure o pool CGNAT antes de importar.")
    for i,(a,b,proto,lo,hi) in enumerate(rules):
        if not any(b.subnet_of(n) for n in nets if n.version==4):
            raise ValueError("Pool público fora da configuração CGNAT: "+str(b))
        for _,other,p,l,h in rules[:i]:
            if proto==p and b.overlaps(other) and lo<=h and l<=hi:
                raise ValueError("Mapeamento público/portas sobreposto.")
    return dict(rules=len(rules),tcp=sum(r[2]=="tcp" for r in rules),
                udp=sum(r[2]=="udp" for r in rules),
                public=sorted({str(r[1]) for r in rules}),
                private=sorted({str(r[0]) for r in rules}))

def latest(cur):
    cur.execute("SELECT id,effective_utc,created_by,rule_count FROM "+TABLE+" ORDER BY effective_utc DESC,id DESC LIMIT 1")
    return cur.fetchone()

def select_snapshot(db,end):
    """Return managed presence and one snapshot for the end of the window.
    Records crossing the activation boundary remain unresolved, not mislabeled.
    A historical window predating the first version must not use today's map.
    """
    end=utc(end).replace(tzinfo=None)
    with db.cursor() as cur:
        cur.execute("SELECT id,effective_utc,body FROM "+TABLE+
                    " WHERE effective_utc<%s ORDER BY effective_utc DESC,id DESC LIMIT 1",(end,))
        row=cur.fetchone()
        if not row:
            return bool(latest(cur)),None
        cur.execute("SELECT MIN(effective_utc) FROM "+TABLE+" WHERE effective_utc>%s",(row[1],))
        next_start=cur.fetchone()[0]
    start,stop,rules=decode_snapshot(json.loads(row[2]))
    start=max(start,utc(row[1]))
    if next_start: stop=min(stop,utc(next_start))
    return True,(start,stop,rules)

def activate(db,obj,pools,actor,expected_id):
    info=validate_candidate(obj,pools)
    with db.cursor() as cur:
        cur.execute("SELECT GET_LOCK('orby_netmap_activate',5)")
        if cur.fetchone()[0]!=1: raise ValueError("Outra ativação em andamento.")
        try:
            old=latest(cur)
            if (old[0] if old else 0)!=expected_id:
                raise ValueError("Mapeamento mudou; importe e revise novamente.")
            cur.execute("SELECT UTC_TIMESTAMP(6)")
            effective=cur.fetchone()[0]
            body=dict(obj,valid_from=utc(effective).isoformat(),valid_until=None)
            cur.execute("INSERT INTO "+TABLE+
                        " (effective_utc,created_by,rule_count,body) VALUES (%s,%s,%s,%s)",
                        (effective,actor,info["rules"],json.dumps(body,ensure_ascii=False)))
            db.commit()
            return int(cur.lastrowid)
        finally:
            cur.execute("SELECT RELEASE_LOCK('orby_netmap_activate')")
            cur.fetchone()

def history(db):
    with db.cursor() as cur:
        cur.execute("SELECT id,effective_utc,created_by,rule_count FROM "+TABLE+
                    " ORDER BY effective_utc DESC,id DESC LIMIT 50")
        return cur.fetchall()
