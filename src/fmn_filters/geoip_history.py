"""Enriquecimento histórico limitado do MariaDB. Nunca reinsere fluxos.
Por padrão somente simula. ClickHouse não é modificado por este módulo.
"""
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .enrichment import Enricher

KEYS=("source","bucket_utc","src_ip","dst_ip","protocol","dst_port","input_if","output_if","netflow_direction")
META=tuple(s+"_"+k for s in ("src","dst") for k in ("asn","asn_name","country","latitude","longitude"))
CAP=20000

def enrich_values(row, geo):
    changes={}
    for side in ("src","dst"):
        data=geo.lookup(row[side+"_ip"])
        asn=row[side+"_asn"]
        if not asn and data.get("asn"):
            asn=changes[side+"_asn"]=int(data["asn"])
        if not row[side+"_asn_name"] and asn and asn==data.get("asn") and data.get("asn_name"):
            changes[side+"_asn_name"]=str(data["asn_name"])[:255]
        if not row[side+"_country"] and data.get("country"):
            changes[side+"_country"]=data["country"]
        # Coordenadas são um par; não combine uma coordenada existente com outra base.
        if row[side+"_latitude"] is None and row[side+"_longitude"] is None and data.get("latitude") is not None and data.get("longitude") is not None:
            changes[side+"_latitude"]=data["latitude"]
            changes[side+"_longitude"]=data["longitude"]
    return changes

def run(db,geo,source,start,end,apply=False):
    now=datetime.now(timezone.utc).replace(tzinfo=None)
    if not timedelta(0)<end-start<=timedelta(minutes=10) or end>now-timedelta(minutes=15):
        raise ValueError("Janela UTC de até 10 minutos, encerrada há pelo menos 15 minutos")
    fields=KEYS+META
    changed=0
    try:
        with db.cursor() as cur:
            cur.execute("SET STATEMENT max_statement_time=20 FOR SELECT "+",".join(fields)+
                        " FROM orby_ip_pairs_minute WHERE source=%s AND bucket_utc>=%s AND bucket_utc<%s LIMIT %s",
                        (source,start,end,CAP+1))
            rows=cur.fetchall()
            if len(rows)>CAP:
                raise ValueError("Mais de 20 mil linhas; reduza a janela. Nenhuma alteração aplicada.")
            for values in rows:
                row=dict(zip(fields,values))
                updates=enrich_values(row,geo)
                if not updates:
                    continue
                changed+=1
                if apply:
                    # Compare-and-set dos metadados originais para evitar sobrescrever atualização concorrente.
                    where=" AND ".join(k+"=%s" for k in KEYS)+" AND "+" AND ".join(k+"<=>%s" for k in META)
                    cur.execute("UPDATE orby_ip_pairs_minute SET "+",".join(k+"=%s" for k in updates)+" WHERE "+where,
                                tuple(updates.values())+tuple(row[k] for k in KEYS+META))
            if apply:
                db.commit()
            else:
                db.rollback()
    except Exception:
        db.rollback()
        raise
    print("MariaDB: examinadas=%d candidatas=%d modo=%s; ClickHouse e contadores não alterados."%(len(rows),changed,"aplicar" if apply else "simular"))
    return changed

def main():
    import os
    from .admin.config_store import read_env
    from .mysql_sink import connection_from_env
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",choices=("huawei","mikrotik"),default="huawei")
    p.add_argument("--start",required=True,help="UTC YYYY-MM-DD HH:MM")
    p.add_argument("--end",required=True,help="UTC YYYY-MM-DD HH:MM")
    p.add_argument("--apply",action="store_true")
    a=p.parse_args()
    start,end=(datetime.strptime(x,"%Y-%m-%d %H:%M") for x in (a.start,a.end))
    os.environ.update(read_env(Path("/etc/orbymon/pipeline.env")))
    env=read_env(Path("/etc/orbymon/ip-analytics.env"))
    if not env.get("ORBYMON_ASN_MMDB") or not env.get("ORBYMON_CITY_MMDB"):
        raise SystemExit("Configure GeoLite2 primeiro")
    geo=Enricher(env["ORBYMON_ASN_MMDB"],env["ORBYMON_CITY_MMDB"])
    db=None
    try:
        db=connection_from_env()
        run(db,geo,a.source,start,end,a.apply)
    finally:
        if db: db.close()
        geo.close()

if __name__=="__main__":
    main()
