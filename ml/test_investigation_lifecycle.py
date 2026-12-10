import unittest,tempfile
from pathlib import Path
import investigation_lifecycle as l
import unified_investigations as u
import cases
class Lifecycle(unittest.TestCase):
 def test_recovery(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); i=l.start(p,'security',{'evidence':{'test':1}});l.recover(p);r=u.query(p,'security',i);self.assertEqual(r['state'],'interrupted');self.assertEqual(r['report']['evidence']['test'],1)
 def test_finish(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);i=l.start(p,'dpi',{'evidence':{}});l.finish(p,i,{'state':'done','text':'ok'});self.assertEqual(u.query(p,'dpi',i)['state'],'done')
   with self.assertRaises(ValueError):l.finish(p,i,{'state':'done'})
 def test_link(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);c=cases.Store(p).create({'cases':[{'device_id':'a'*32}]},'test');i=l.start(p,'dpi',{});l.finish(p,i,{'state':'partial'});v=dict(kind='dpi',id=i,case_id=c['id'],note='manual');l.link(p,v);l.link(p,v);self.assertEqual(len(l.timeline(p,c['id'])['rows']),2)
 def test_invalid(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(ValueError):l.link(Path(d),{})
