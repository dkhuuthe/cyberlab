from contextlib import closing
import unittest,tempfile,sqlite3,json,time
from pathlib import Path
from risk import Risk
class TestRisk(unittest.TestCase):
 def test_correlation(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);key=p/'key';key.write_bytes(b'x'*32);db=p/'db';now=int(time.time());mac='02:00:00:00:00:01'
   events=[('behavior',dict(mac=mac,risk_score=100)),('alerts',dict(mac=mac,type='DNS_DGA_HEURISTIC')),('alerts',dict(type='SIGNATURE_MATCH',source='192.168.50.10',severity='HIGH',rule_id=1)),('tls',dict(mac=mac,type='POSSIBLE_DOH'))]
   with closing(sqlite3.connect(db)) as c, c:
    c.execute('create table events(source,ts,body)');c.executemany('insert into events values(?,?,?)',[(s,now,json.dumps(dict(v,timestamp=now))) for s,v in events])
   r=Risk(p,db,key);v=r.snapshot(now);self.assertEqual(v['devices'][0]['risk'],30);self.assertEqual(v['unassigned_count'],1);id=v['devices'][0]['device_id'];row=dict(model='model-1',timestamp=now,device_id=id,score=.1,flagged=True);r.save([row,row]);r=Risk(p,db,key);self.assertEqual(len(r.history(now)),1);self.assertEqual(r.snapshot(now)['devices'][0]['risk'],60);self.assertNotIn(mac,json.dumps(r.snapshot(now)))
