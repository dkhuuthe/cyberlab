import unittest,tempfile
from pathlib import Path
import investigation_history as h
class HistoryTest(unittest.TestCase):
 def test_persistence(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);h.save(p,{'job_id':'a'*32,'state':'done','text':'test'});self.assertEqual(h.history(p)['rows'][0]['text'],'test');self.assertEqual(h.history(p,1)['rows'],[])
 def test_page(self):
  with self.assertRaises(ValueError):h.history(Path('/unused'),50)
