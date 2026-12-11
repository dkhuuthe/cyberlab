from contextlib import closing
import unittest,tempfile,sqlite3,time,json,hashlib
from pathlib import Path
import numpy as np, sklearn,joblib
from sklearn.ensemble import IsolationForest
from live import Live,FEATURES
class TestLive(unittest.TestCase):
 def test_inference(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);p=root/'model-1';p.mkdir();key=root/'key';key.write_bytes(b'x'*32);db=root/'db';now=int(time.time());m=IsolationForest(random_state=42,n_estimators=5).fit(np.random.default_rng(42).random((100,14)));f=p/'model.joblib';joblib.dump(m,f);(p/'model.json').write_text(json.dumps(dict(schema='cyberlab.model.v1',features=FEATURES,model='iforest',sklearn=sklearn.__version__,numpy=np.__version__,joblib=joblib.__version__,model_sha256=hashlib.sha256(f.read_bytes()).hexdigest())))
   v=dict(timestamp=now,mac='02:00:00:00:00:01',window_seconds=60,state='monitoring',metric_names=['packets','ip_bytes','destinations','ports','dns_packets'],metrics=[100,10000,5,4,10],inbound_packets=20,inbound_bytes=2000,samples=10,risk_score=0)
   with closing(sqlite3.connect(db)) as c, c:c.execute('create table events(source,ts,body)');c.execute('insert into events values(?,?,?)',('behavior',now,json.dumps(v)))
   live=Live(root,db,key);live.select(p);live.tick();live.tick();self.assertEqual(len(live.rows),1);self.assertEqual(len(live.rows[0]['device_id']),32);self.assertTrue(live.path.exists());live.stop();self.assertFalse(live.path.exists())
