"""Painel do piloto e indicação de limites do detalhe nas telas existentes."""
import re

MY = {"type":"mysql","uid":"orbyflow-mysql"}
UID = 'orbyflow-historico'
TAG = 'historico-piloto-v1'
LINK = {'type':'link','title':'Cobertura e disco','url':'/d/'+UID,'keepTime':True}
LOW = "TIMESTAMPADD(SECOND,$__unixEpochFrom(),'1970-01-01')"
HIGH = "TIMESTAMPADD(SECOND,$__unixEpochTo(),'1970-01-01')"
RANGE = f"stamp>={LOW} AND stamp<{HIGH}"
EPOCH = "TIMESTAMPDIFF(SECOND,'1970-01-01',stamp)"
SPAN = "IF($__unixEpochTo()-$__unixEpochFrom()>2592000,60,5)"


def panel(i,title,sql,x,y,w,h,series=False,description=''):
    target = dict(datasource=MY,refId='A',rawQuery=True,rawSql=sql,editorMode='code',
                  format='time_series' if series else 'table')
    return dict(id=i,title=title,description=description,type='timeseries' if series else 'table',
                gridPos=dict(x=x,y=y,w=w,h=h),datasource=MY,targets=[target],
                fieldConfig={'defaults':{'custom':{'spanNulls':False}} if series else {},'overrides':[]},
                options={'legend':{'displayMode':'list','placement':'bottom','showLegend':True}}
                if series else {'showHeader':True,'cellHeight':'sm'})


def banner(kind,engine):
    n = kind[-1]
    # Usar limites da fonte real. A presença de extremos não prova continuidade.
    if engine=='MariaDB':
        lo,hi = 'oldest'+n,'newest'+n
        source = 'orby_pilot_space ORDER BY stamp DESC LIMIT 1'
        status = f"""CASE WHEN stamp<UTC_TIMESTAMP()-INTERVAL 15 MINUTE THEN 'Monitor atrasado'
          WHEN {lo} IS NULL THEN 'Sem dados'
          WHEN {LOW}<{lo} OR {HIGH}>{hi}+INTERVAL 5 MINUTE THEN 'PARCIAL • revise a janela'
          ELSE 'Dentro dos limites • conferir lacunas' END"""
        return f"""SELECT {status} AS Cobertura,CAST({lo} AS CHAR) AS `Início UTC`,
           CAST({hi} AS CHAR) AS `Último UTC`,CAST(stamp AS CHAR) AS `Verificação UTC` FROM {source}"""
    return f"""SELECT IF(COUNT(*)>0 AND MIN(stamp)<={LOW} AND MAX(stamp)+INTERVAL 1 HOUR>={HIGH}
          AND COUNT(*)=TIMESTAMPDIFF(HOUR,MIN(stamp),MAX(stamp))+1,
          'Horas conferidas por lote','Cobertura parcial ou pendente') AS `Validação V2`,
          CAST(MIN(stamp) AS CHAR) AS `Primeira hora UTC`, CAST(MAX(stamp) AS CHAR) AS `Última hora UTC`
          FROM orby_pilot_history WHERE kind='{kind}' AND span_min=60 AND stamp>=UTC_TIMESTAMP()-INTERVAL 7 DAY
          AND stamp+INTERVAL 1 HOUR>{LOW} AND stamp<{HIGH}"""


def walk(panels):
    for p in panels:
        yield p
        yield from walk(p.get('panels',[]))


def enhance(board):
    if TAG in board.get('tags',[]):
        return False
    sources = set()
    for p in walk(board['panels']):
        if p.get('id',0)>=9600:
            raise ValueError('ID reservado em '+board['uid'])
        for t in p.get('targets',[]):
            sql = t.get('rawSql','')
            ds = t.get('datasource') or p.get('datasource') or {}
            uid = ds.get('uid') if isinstance(ds,dict) else None
            if uid not in (MY['uid'],'orbyflow-clickhouse'):
                continue
            engine = 'MariaDB' if uid==MY['uid'] else 'ClickHouse'
            for kind,table in [('f2','orby_ip_pairs_minute'),('f4','orby_flow_minute')]:
                if re.search(r'\b'+table+r'\b',sql,re.I) and 'huawei' in sql.lower():
                    sources.add((kind,engine))
            if 'orby_flow_minute' in sql and board['uid']=='orbyflow-cgnat-assinantes':
                sources.add(('f4',engine))
                p['title']='Destinos do assinante • período selecionado, sujeito à retenção F4'
                p['description']='Fluxos amostrados. Os dados anteriores à troca inicial podem estar ausentes.'
            if 'orby_flow_minute' in sql and board['uid']=='orbyflow-ataques-originados':
                old='bucket_utc>=UTC_TIMESTAMP()-INTERVAL 2 DAY'
                if old not in sql:
                    raise ValueError('Revisar consulta de múltiplos destinos')
                t['rawSql']=sql.replace(old,'$__timeFilter(bucket_utc)')
                p['title']='Saída para muitos destinos na mesma porta • período selecionado'
                p['description']='Amostrado. Verifique a cobertura F4. O limiar de 20 destinos vale para a janela selecionada.'
        if board['uid']=='orbyflow-ataques-originados' and p['type']=='text':
            opt=p['options']
            opt['content']=opt['content'].replace('as últimas 48 horas','o período selecionado com a cobertura F4 disponível')
    if not sources and board['uid']!='orbyflow-central':
        return False
    board.setdefault('tags',[]).append(TAG)
    board.setdefault('links',[]).append(LINK)
    top=[]
    for i,(kind,engine) in enumerate(sorted(sources)):
        top.append(panel(9600+i,kind.upper()+' Huawei • detalhe '+engine+' • ausência de dados não indica tráfego zero',
                         banner(kind,engine),0,i*4,24,4,description='Limites do detalhe. Eventos e agregados têm retenções próprias. A validação histórica aguarda fluxos tardios.'))
    for p in walk(board['panels']):
        p['gridPos']['y']+=len(top)*4
    board['panels']=top+board['panels']
    return True


def dashboard():
    panels = []
    def add(title,sql,y,h=7,x=0,w=24,series=False,note=''):
        panels.append(panel(len(panels)+1,title,sql,x,y,w,h,series,note))
    add('Disco de dados e meta de 150 GB • última coleta',"""
        SELECT CAST(stamp AS CHAR) AS UTC,ROUND(used_g,2) AS `Dados GiB`,ROUND(free_g,2) AS `Livre GiB`,
        ROUND(margin_g,2) AS `Até proteção GiB`, ROUND(host_g,2) AS `Raiz + dados GiB`,
        ROUND(150000000000/1073741824*0.8-host_g,2) AS `Folga com 20% GiB`,
        IF(stamp<UTC_TIMESTAMP()-INTERVAL 15 MINUTE,'ATRASADA','Recente') AS Coleta,
        IF(rolling_ok,'OK','Revisar') AS Rotação,IF(retention_ok,'OK','Revisar') AS Retenção
        FROM orby_pilot_space ORDER BY stamp DESC LIMIT 1""",0,4,
        note="Estimativa em disco único, antes de formatação. Estado dos timers e resultado mais recente.")
    add('Tendência líquida em 24 h • inclui expurgos',"""
        SELECT ROUND(a.used_g-b.used_g,2) AS `GiB por dia`,
        IF(a.used_g>b.used_g,ROUND(GREATEST(a.margin_g,0)*24/(a.used_g-b.used_g),1),NULL) AS `Horas até proteção`,
        ROUND(a.host_g+(a.used_g-b.used_g),2) AS `Raiz + dados em 24 h (GiB)`
        FROM orby_pilot_space a JOIN orby_pilot_space b ON b.stamp=a.stamp-INTERVAL 1 DAY
        WHERE a.stamp=(SELECT MAX(stamp) FROM orby_pilot_space)""",4,4,
        note="Exige duas leituras separadas por 24 h. Projeção linear, mantendo raiz estável.")
    add('Disco • GiB',f"SELECT {EPOCH} AS time,used_g AS Dados,free_g AS Livre,margin_g AS Margem FROM orby_pilot_space WHERE {RANGE} ORDER BY stamp",8,8,0,12,True)
    add('MariaDB • GiB alocados com índices',f"""SELECT {EPOCH} AS time,f2_g AS F2,f4_g AS F4,
        traffic_g AS Tráfego,compressed_g AS `Em formato comprimido` FROM orby_pilot_space WHERE {RANGE} ORDER BY stamp""",
        8,8,12,12,True,"A curva comprimida soma as tabelas com ROW_FORMAT=Compressed. Não representa economia em bytes.")
    add('Huawei • cobertura dos resumos no intervalo',f"""SELECT k.kind AS Fonte,{SPAN} AS `Minutos por bloco`,
        COUNT(h.stamp) AS Blocos,COALESCE(SUM(h.origin='ClickHouse V2'),0) AS `V2 fechados`,
        CAST(MIN(h.stamp) AS CHAR) AS `Primeiro UTC`,CAST(MAX(h.stamp) AS CHAR) AS `Último UTC`,
        IF(COUNT(h.stamp)=0,'SEM COBERTURA',IF(COUNT(h.stamp)=
        CEIL($__unixEpochTo()/({SPAN}*60))-FLOOR($__unixEpochFrom()/({SPAN}*60)),'Coberto','PARCIAL')) AS Estado
        FROM (SELECT 'f2' kind UNION ALL SELECT 'f4') k LEFT JOIN orby_pilot_history h
        ON k.kind=h.kind AND h.span_min={SPAN} AND h.stamp<{HIGH} AND TIMESTAMPADD(MINUTE,h.span_min,h.stamp)>{LOW}
        GROUP BY k.kind""",16,5)
    for i,k in enumerate(('f2','f4')):
        add(k.upper()+' Huawei • Mbps estimados por origem',f"""SELECT {EPOCH} AS time,
          IF(origin='MariaDB',octets*8/(span_min*60000000),NULL) AS MariaDB,
          IF(origin='ClickHouse V2',octets*8/(span_min*60000000),NULL) AS `ClickHouse V2`,
          IF(origin='CH V2 provisório',octets*8/(span_min*60000000),NULL) AS Provisório
          FROM (SELECT stamp,origin,octets,span_min FROM orby_pilot_history
            WHERE kind='{k}' AND span_min={SPAN} AND {RANGE}
            UNION ALL
            SELECT TIMESTAMPADD(MINUTE,a.span_min,a.stamp),NULL,NULL,a.span_min
            FROM orby_pilot_history a WHERE a.kind='{k}' AND a.span_min={SPAN}
            AND a.stamp>={LOW} AND TIMESTAMPADD(MINUTE,a.span_min,a.stamp)<{HIGH}
            AND NOT EXISTS (SELECT 1 FROM orby_pilot_history b WHERE b.kind=a.kind
              AND b.span_min=a.span_min AND b.stamp=TIMESTAMPADD(MINUTE,a.span_min,a.stamp))
          ) samples ORDER BY stamp""",
          21,8,12*i,12,True,"Blocos de 5 min por 30 dias, depois 1 h por até 90 dias. Valores de F2 e F4 não devem ser somados.")
    add('Tempo das consultas de validação • ms',f"""SELECT {EPOCH} AS time,
        MAX(maria_ms) AS `MariaDB 5 min`,MAX(IF(span_min=5,ch_ms,NULL)) AS `CH 5 min`,
        MAX(IF(span_min=60,ch_ms,NULL)) AS `CH 1 h` FROM orby_pilot_checks WHERE {RANGE} GROUP BY stamp ORDER BY stamp""",
        29,7,series=True,note="Tempo no coletor, incluindo transferência. Não mede a renderização do navegador.")
    add('Validações por janela UTC • 100 verificações mais recentes',f"""SELECT CAST(checked AS CHAR) AS `Coleta UTC`,
        UPPER(kind) AS Fonte,CAST(stamp AS CHAR) AS `Início UTC`,span_min AS Minutos,result AS Resultado,
        maria_ms AS `MariaDB ms`, ch_ms AS `CH ms` FROM orby_pilot_checks WHERE {RANGE}
        ORDER BY checked DESC,stamp DESC LIMIT 100""",36,10)
    add('Grafana • média das consultas SELECT no MariaDB em ms',f"""
        SELECT TIMESTAMPDIFF(SECOND,'1970-01-01',a.stamp) AS time,
        IF(a.grafana_queries>b.grafana_queries AND a.grafana_ps>b.grafana_ps,
        (a.grafana_ps-b.grafana_ps)/(a.grafana_queries-b.grafana_queries)/1000000000,NULL) AS `Tempo médio`
        FROM orby_pilot_space a JOIN orby_pilot_space b ON b.stamp=a.stamp-INTERVAL 5 MINUTE
        WHERE a.stamp>={LOW} AND a.stamp<{HIGH} ORDER BY a.stamp""",46,7,series=True,
        note="Exige duas coletas e performance_schema com estatísticas ativas. Sem amostra, o gráfico fica vazio.")
    return dict(uid=UID,title='OrbyFlow • Cobertura e armazenamento',tags=[TAG],schemaVersion=39,
                editable=False,refresh='5m',time={'from':'now-24h','to':'now'},panels=panels,
                links=[dict(LINK,title='Central OrbyFlow',url='/d/orbyflow-central')])
