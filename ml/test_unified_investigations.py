import unittest,tempfile
from pathlib import Path
import unified_investigations as u
class TestCatalog(unittest.TestCase):
 def test_roundtrip(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);u.save(root,'dpi',{'state':'done','text':'hello'});u.save(root,'security',{'state':'failed'})
   rows=u.query(root)['rows'];self.assertEqual(len(rows),2)
   r=u.query(root,'dpi',search='hello')['rows'][0];self.assertEqual(u.query(root,'dpi',r['id'])['report']['text'],'hello')
   self.assertEqual(len(u.query(root,state='failed')['rows']),1)
 def test_missing(self):
  with tempfile.TemporaryDirectory() as d:self.assertEqual(u.query(Path(d))['sources']['wifi'],'missing')
 def test_invalid(self):
  with self.assertRaises(ValueError):u.query(Path('.'),'wifi','../')
