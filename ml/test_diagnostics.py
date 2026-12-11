from contextlib import closing
import unittest,tempfile,csv,json,hashlib,sqlite3
from pathlib import Path
from diagnostics import readiness,History,failure
from train import FEATURES
class Diagnostics(unittest.TestCase):
 def test_preflight(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp);db=p/'telemetry.sqlite'
   with closing(sqlite3.connect(db)) as c, c:c.execute('CREATE TABLE events(source,ts)');c.execute("INSERT INTO events VALUES('behavior',99999)")
   for n in (48,180):
    f=p/'features.csv'
    with f.open('w') as out:
     w=csv.writer(out);w.writerow(['timestamp','device_id','label']+FEATURES)
     for i in range(n):w.writerow([1000+i*60,'a'*32,'unknown']+[0]*14)
    (p/'manifest.json').write_text(json.dumps({'schema':'cyberlab.behavior.v1','features':FEATURES,'rows':n,'sha256':{'features.csv':hashlib.sha256(f.read_bytes()).hexdigest()}}))
    r=readiness(p,db);self.assertEqual(r['ready'],n==180);self.assertEqual(r['test_rows'],n-int(n*.8));self.assertTrue(r['newer_telemetry'])
   f.write_text('corrupt');self.assertFalse(readiness(p,db)['ready'])
 def test_history(self):
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)/'jobs.sqlite';h=History(p);h.save({'output':'model-1','state':'running','started':1});self.assertEqual(History(p).list()[0]['state'],'interrupted')
   h.save({'output':'model-2','state':'done','started':2});self.assertEqual(History(p).list()[0]['state'],'done')
 def test_error(self):
  self.assertEqual(failure('need >=100 eligible train rows',1),'Insufficient samples after time split');self.assertNotIn('secret',failure('secret',1))
