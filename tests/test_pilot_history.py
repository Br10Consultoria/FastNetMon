from datetime import datetime, timedelta
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock, patch
import json
import runpy

root=Path(__file__).resolve().parents[1]
app=runpy.run_path(str(root/'scripts/pilot-capacity-install.py'))
h=app['hist']
a=h['A']
l=app['layout']
start=datetime(2027,1,2,1)
end=start+timedelta(minutes=5)


def sample():
    rows=[]
    actual=[]
    for i in range(-10,14):
        stamp=start+i*timedelta(seconds=30)
        name=a['filename'](stamp)
        token='pairs:huawei:'+name+':10:20'
        minute=str(stamp.replace(second=0))
        manifest={minute:[1,2,3,4,5,6]}
        rows.append((name,10,20,token,'delivered',2,1,json.dumps(manifest),1))
        if start<=stamp<end:
            actual.append([minute,token,1,2,3,4])
    return rows,actual


class History(TestCase):
    def validate(self,rows,actual):
        with patch.dict(a,batches=lambda *args:rows,reader=lambda sql:actual):
            return h['certified'](None,'f2',start,end,end+timedelta(minutes=2),[None,None])[0]

    def test_huawei_window(self):
        rows,actual=sample()
        minutes=self.validate(rows,actual)
        self.assertEqual(h['consolidate'](minutes,start,5),(20,30,40))
        self.assertFalse(self.validate(rows[1:],actual))
        self.assertFalse(self.validate(rows,actual[:-1]))
        self.assertFalse(self.validate(rows,actual+[["2027-01-01 00:00:00","x",1,2,3,4]]))
        actual[0][3]+=1
        self.assertFalse(self.validate(rows,actual))

    def test_previous_window_cannot_certify_next(self):
        rows,actual=sample()
        with patch.dict(a,batches=lambda *args:rows,reader=lambda sql:actual):
            self.assertFalse(h['certified'](None,'f2',end,end+(end-start),end+timedelta(minutes=7),[None,None])[0])
            self.assertFalse(h['certified'](None,'f4',start,end,end+timedelta(minutes=2),[None,None])[0])

    def test_selection(self):
        db=MagicMock()
        data={str(start+i*timedelta(minutes=1)):(1,2,3) for i in range(60)}
        recent=dict(list(data.items())[:5])
        for span,live,ch,want in [(5,recent,{},'MariaDB'),(5,recent,recent,'MariaDB'),
                                   (5,{},recent,'CH V2 provisório'),(5,{},{},None),
                                   (60,{},data,'ClickHouse V2'),(60,{},{},None)]:
            save=MagicMock()
            with patch.dict(h['measure'].__globals__,save=save,maria=lambda *a:live,certified=lambda *a:(ch,'test')):
                h['measure'](db,'f4',start,span,start+timedelta(hours=8))
            if want:
                self.assertEqual(save.call_count,13 if span==60 else 1)
                self.assertEqual(save.call_args.args[-2:],(want,(span,2*span,3*span)))
            else:
                save.assert_not_called()

    def test_eligibility(self):
        c=MagicMock()
        c.fetchall.return_value=[]
        self.assertEqual(h['next_hour'](c,'f2',datetime(2027,1,2,6,5)),start-timedelta(hours=1))
        self.assertEqual(h['next_hour'](c,'f2',datetime(2027,1,2,6,10)),start)

    def test_known_dashboards(self):
        for folder in ('dashboards','dashboards-clickhouse'):
            for path in (root/'grafana'/folder).glob('*.json'):
                board=json.loads(path.read_bytes())
                previous=len(board['panels'])
                modified=l.enhance(board)
                self.assertFalse(l.enhance(board))
                if path.stem in ('orbyflow-ataques-originados','orbyflow-cgnat-assinantes'):
                    self.assertTrue(modified)
                    self.assertGreater(len(board['panels']), previous)
                    self.assertNotIn('INTERVAL 2 DAY', json.dumps(board))
                if modified:
                    self.assertEqual(len({p['id'] for p in board['panels']}),len(board['panels']))
        self.assertIn('PARCIAL',json.dumps(l.dashboard()))

    def test_deploy_and_rollback(self):
        import tempfile
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)
            boards=base/'boards'
            boards.mkdir()
            system=base/'system'
            system.mkdir()
            prior={}
            for name in ('orbyflow-ataques-originados','orbyflow-cgnat-assinantes','orbyflow-central'):
                path=boards/(name+'.json')
                if name=='orbyflow-central':
                    path.write_text(json.dumps(dict(uid=name,panels=[])))
                else:
                    path.write_bytes((root/'grafana/dashboards'/path.name).read_bytes())
                prior[path.name]=path.read_bytes()
            original=app['apply'].__globals__
            for failure in (False,True):
                verify=Mock(side_effect=RuntimeError if failure else None)
                fake=dict(boards=boards,backup=base/'backup',live=base/'lib',system=system,
                          hist={'connect':MagicMock(),'create':Mock()},ctl=Mock(return_value='a'),
                          verify=verify)
                with patch.dict(original,**fake),patch('subprocess.run'),patch('os.fchown'):
                    changes=app['plan']()
                    if failure:
                        with self.assertRaises(RuntimeError):
                            app['apply'](changes)
                    else:
                        app['apply'](changes)
                        self.assertTrue((boards/'orbyflow-historico.json').exists())
                        app['rollback']()
                    self.assertEqual({x.name:x.read_bytes() for x in boards.iterdir()},prior)
                    self.assertEqual(list(system.iterdir()),[])
