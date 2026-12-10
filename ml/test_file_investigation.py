import unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ml'))
import file_investigation as f
class Tests(unittest.TestCase):
 def test_privacy(self):
  b=f.briefing([dict(bytes=3,verdict='unknown',sha256='secret',label='secret',session='secret')]);self.assertNotIn('secret',str(b));self.assertEqual(b['total_bytes'],3)
 def test_invalid(self):self.assertEqual(f.briefing([dict(bytes=True,verdict='unknown')])['rows'],[])
 def test_limit(self):self.assertEqual(len(f.briefing([dict(bytes=3,verdict='unknown')]*100)['rows']),64)
