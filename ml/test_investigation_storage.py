import unittest,tempfile,json,hashlib
from pathlib import Path
import cases, investigation_lifecycle as l, investigation_storage as s
class Storage(unittest.TestCase):
 def test_export(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);c=cases.Store(p).create({'cases':[{'device_id':'a'*32}]},'case');i=l.start(p,'dpi',{'evidence':{'x':1}});l.finish(p,i,{'state':'done'});l.link(p,dict(kind='dpi',id=i,case_id=c['id'],note='test'));v=s.export(p,c['id']);self.assertEqual(hashlib.sha256(v['bundle_json'].encode()).hexdigest(),v['sha256']);self.assertEqual(json.loads(v['bundle_json'])['reports'][0]['id'],i);self.assertTrue(any(x['status']=='ok' for x in s.status(p)['databases']))
 def test_protected_cleanup(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);c=cases.Store(p).create({'cases':[{'device_id':'a'*32}]},'case');i=l.start(p,'dpi',{});l.finish(p,i,{'state':'done'});l.link(p,dict(kind='dpi',id=i,case_id=c['id'],note='test'))
   with l.db(p) as db:db.executemany('INSERT INTO reports VALUES(?,?,?,?,?)',[(f'{n:032x}',2000000000,'done','{}','dpi') for n in range(499)])
   l.start(p,'security',{})
   with l.db(p) as db:self.assertIsNotNone(db.execute('SELECT id FROM reports WHERE id=?',(i,)).fetchone());self.assertLessEqual(db.execute('SELECT count(*) FROM reports').fetchone()[0],500)
