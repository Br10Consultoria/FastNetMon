"""6/24-hour correlation using complete hourly snapshots only."""
import argparse,json
import time
from datetime import datetime,timedelta,timezone
from . import behavior_history as hist
from .behavior_watch import end_hour

def run(db,end=None,dry_run=False):
    end=end or end_hour()
    results=[]
    try:
        with db.cursor() as cur:
            for hours in hist.HORIZONS:
                state,available,rows,thresholds,reason=hist.load(cur,end,hours)
                findings=[]
                if state=="complete":
                    try: findings=hist.analyze(rows,hours,thresholds)
                    except OverflowError:
                        state="limit";reason="Limite de candidatos excedido; nenhum resultado parcial."
                print("Comportamento %dh UTC fim=%s estado=%s cobertura=%d/%d pares/fatias=%d candidatos=%d dry_run=%s"%(hours,end,state,available,hours,len(rows),len(findings),dry_run))
                if not dry_run:
                    cur.execute("DELETE FROM orby_behavior_long_findings WHERE bucket_end=%s AND horizon=%s",(end,hours))
                    for f in findings:
                        cur.execute("INSERT INTO orby_behavior_long_findings(bucket_end,horizon,protocol,direction,kind,network,ip,port,peers,slices,records,detail) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(end,hours,f["protocol"],f["direction"],f["kind"],f["network"],f["ip"],f["port"],f["peers"],f["slices"],f["records"],json.dumps(f,ensure_ascii=False)))
                    cur.execute("INSERT INTO orby_behavior_long_windows(bucket_end,horizon,state,available,observed,signals,reason,checked_at) VALUES (%s,%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE state=VALUES(state),available=VALUES(available),observed=VALUES(observed),signals=VALUES(signals),reason=VALUES(reason),checked_at=VALUES(checked_at)",(end,hours,state,available,len(rows),len(findings),reason))
                results.append((hours,state,available,len(findings)))
            if not dry_run:
                for table in ("orby_behavior_long_windows","orby_behavior_long_findings"):
                    cur.execute("DELETE FROM "+table+" WHERE bucket_end<%s",(end-timedelta(days=30),))
        if not dry_run: db.commit()
    except Exception:
        db.rollback();raise
    return results

def run_scheduled(db, sleep=time.sleep):
    """Aguardar o produtor horário sem manter uma transação entre tentativas."""
    end = end_hour()
    for attempt in range(4):
        with db.cursor() as cur:
            cur.execute("SELECT 1 FROM orby_behavior_snapshots WHERE bucket_end=%s", (end,))
            ready = cur.fetchone() is not None
        # Em REPEATABLE READ a consulta seguinte precisa de uma visão nova.
        db.rollback()
        if ready:
            break
        if attempt < 3:
            sleep(10)
    # Se faltar a hora, registrar cobertura incompleta sem fabricar dados.
    return run(db, end=end)


def main():
    from .mysql_sink import connection_from_env
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dry-run",action="store_true")
    a=p.parse_args();db=connection_from_env()
    try:
        if a.dry_run:
            run(db, dry_run=True)
        else:
            run_scheduled(db)
    finally: db.close()
if __name__=="__main__": main()
