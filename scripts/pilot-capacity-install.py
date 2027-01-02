"""Instalação reversível de monitor e dashboards. Sem expurgo de dados de fluxo."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import runpy
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'grafana'))
import history_layout as layout

ui = runpy.run_path(str(HERE/'pilot-ui.py'))
hist = runpy.run_path(str(HERE/'pilot-history.py'))
boards, regular, atomic = (ui[x] for x in ('BOARDS','regular','atomic'))
ctl, require = ui['ctl'], ui['require']
backup = Path('/root/orbyflow-capacity-v1')
live = Path('/usr/local/lib/orbyflow-capacity-v1')
unit = 'orbyflow-capacity-v1'
system = Path('/etc/systemd/system')
files = ('pilot-history.py','pilot-day-coverage.py','pilot-storage-parity.py','pilot-storage-review.py')
service = f"""[Unit]
Description=OrbyFlow - capacidade e cobertura Huawei
After=mariadb.service clickhouse-server.service
[Service]
Type=oneshot
ExecStart=/opt/orbymon/.venv/bin/python -IBu {live}/pilot-history.py
TimeoutStartSec=145
Nice=15
IOSchedulingClass=idle
NoNewPrivileges=yes
ProtectHome=true
ProtectSystem=strict
PrivateTmp=true
MemoryMax=240M
"""
timer = """[Unit]
Description=OrbyFlow - verificação a cada cinco minutos
[Timer]
OnCalendar=*-*-* *:02/5:15 UTC
AccuracySec=10s
Persistent=true
[Install]
WantedBy=timers.target
"""


def encode(doc):
    return (json.dumps(doc,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode()


def plan():
    require(boards.resolve()==boards and boards.is_dir(),'Diretório inesperado')
    changes = {}
    owner = None
    for path in sorted(boards.glob('orbyflow-*.json')):
        data,perm = regular(path)
        board=json.loads(data)
        if board['uid']=='orbyflow-central':
            owner=perm
        require(board['uid']!=layout.UID and layout.TAG not in board.get('tags',[]),'Já publicado')
        if layout.enhance(board):
            changes[path.name] = data,encode(board),perm
            print(path.name, [p['title'].split(' • ')[0] for p in board['panels'] if p['id']>=9600])
    require(owner and 'orbyflow-ataques-originados.json' in changes and
            'orbyflow-cgnat-assinantes.json' in changes, 'Catálogo incompatível')
    changes[layout.UID+'.json'] = None,encode(layout.dashboard()),owner
    return changes


def check(c):
    require(live.parent.resolve()==live.parent,'Diretório de instalação inesperado')
    for name in ('mariadb','clickhouse-server','grafana-server','orbyflow-pilot-rolling.timer'):
        require(ctl('is-active',name)=='active','Inativo '+name)
    c.execute("SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_grafana' AND Host='127.0.0.1'")
    require(c.fetchone()==(1,),'Conta Grafana ausente')
    c.execute("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
              "AND TABLE_NAME IN ('orby_flow_minute','orby_traffic_minute') AND ROW_FORMAT='Compressed'")
    require(c.fetchone()==(2,), 'Falta instalar retenção curta')
    for kind in hist['TABLES']:
        spec=hist['A']['SPECS'][kind]
        c.execute(f'SELECT token,delivery_version,minute_manifest,manifest_verified_at FROM orby_{kind}_outbox LIMIT 0')
        hist['A']['reader'](f'SELECT {kind}_batch_token FROM orbyflow.{spec[2]} LIMIT 0')
    require(not backup.exists() and not live.exists() and not any((system/(unit+e)).exists()
            for e in ('.timer','.service')), 'Instalação existente. Use verify ou rollback.')


def verify():
    require(ctl('is-active',unit+'.timer')=='active','Timer inativo')
    for path in backup.glob('new-*.json'):
        require(regular(boards/path.name[4:])==regular(path),'Painel alterado '+path.name)
    health=ui['command']('curl','-q','--noproxy','*','-kfsS','--max-time','10','https://127.0.0.1:3000/api/health')
    require(json.loads(health)['database']=='ok','Grafana indisponível')
    with hist['connect'](lock=False) as db, db.cursor() as c:
        c.execute("SELECT stamp,used_g,margin_g,oldest2,newest2,oldest4,newest4 FROM orby_pilot_space "
                  "WHERE stamp>=UTC_TIMESTAMP()-INTERVAL 15 MINUTE ORDER BY stamp DESC LIMIT 1")
        sample=c.fetchone()
        require(sample,'Sem coleta recente')
        print('UTC, uso e margem GiB, extremos UTC F2/F4',*sample)
        c.execute("SELECT kind,stamp,span_min,result,maria_ms,ch_ms FROM orby_pilot_checks ORDER BY checked DESC LIMIT 4")
        rows=c.fetchall()
        for row in rows:
            print(*row)
        require({r[0] for r in rows}=={'f2','f4'},'Faltam verificações de origem')
    print('Monitor ativo. Conferir visualmente o dashboard e as coberturas.')


def rollback():
    require(backup.is_dir() and backup.resolve()==backup,'Backup ausente')
    changes=[]
    for path in backup.glob('new-*.json'):
        target=boards/path.name[4:]
        old=backup/('old-'+target.name)
        if not target.exists() or (old.exists() and regular(old)==regular(target)):
            continue
        require(regular(target)==regular(path),'Painel alterado após instalação '+target.name)
        changes.append((target,old))
    for target,old in changes:
        if old.exists():
            atomic(target,*regular(old))
        else:
            target.unlink()
    if (system/(unit+'.timer')).exists():
        ctl('disable','--now',unit+'.timer')
        ctl('stop',unit+'.service')
    for ext in ('.timer','.service'):
        (system/(unit+ext)).unlink(missing_ok=True)
    ctl('daemon-reload')
    if live.exists():
        for name in files:
            (live/name).unlink(missing_ok=True)
        live.rmdir()
    backup.rename(backup.with_name(backup.name+'-revertido-'+str(time.time_ns())))
    print('Painéis restaurados. Tabelas auxiliares e leitura de métricas preservadas.')


def apply(changes):
    before=ctl('show',ui['OBSERVER'],'-p','InvocationID','--value')
    backup.mkdir(mode=0o700)
    try:
        for name,(old,new,perm) in changes.items():
            if old is not None:
                atomic(backup/('old-'+name),old,perm)
            atomic(backup/('new-'+name),new,perm)
            require(regular(backup/('new-'+name))==(new,perm),'Falha no pacote de painel')
            if old is not None:
                require(regular(backup/('old-'+name))==(old,perm),'Falha ao conferir backup')
        live.mkdir(mode=0o700,parents=True)
        for name in files:
            atomic(live/name,regular(HERE/name)[0],(0,0,0o600))
        with hist['connect']() as db, db.cursor() as c:
            hist['create'](c)
        for ext,data in (('.service',service),('.timer',timer)):
            atomic(system/(unit+ext),data.encode(),(0,0,0o644))
        ctl('daemon-reload')
        import subprocess
        subprocess.run(['systemctl','start',unit+'.service'],timeout=160,check=True)
        for name,(old,new,perm) in changes.items():
            path=boards/name
            require(not os.path.lexists(path) if old is None else regular(path)==(old,perm),'Alteração concorrente '+name)
            atomic(path,new,perm)
        ctl('enable','--now',unit+'.timer')
        verify()
        require(before==ctl('show',ui['OBSERVER'],'-p','InvocationID','--value'),'Observador mudou')
    except BaseException:
        rollback()
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=['check','apply','rollback','verify'])
    args=parser.parse_args()
    require(os.geteuid()==0,'Execute com root')
    os.umask(0o077)
    lock=os.open('/run/orbyflow-capacity.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_CREAT,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if args.mode in ('check','apply'):
        changes=plan()
        with hist['connect']() as db, db.cursor() as c:
            check(c)
        if args.mode=='apply':
            apply(changes)
        else:
            print('Prévia concluída sem alterar os dados')
    elif args.mode=='rollback':
        rollback()
    else:
        verify()
