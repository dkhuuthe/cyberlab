import unittest,tempfile
from pathlib import Path
import learning
import numpy as np
class TestLearning(unittest.TestCase):
 def test_schedule(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);self.assertFalse(learning.due(learning.read(p),100000));s=learning.configure(p,dict(enabled=True,interval_hours=6,hours=24));self.assertTrue(learning.due(s,100000));self.assertFalse(learning.due(dict(s,last_attempt=99999),100000));self.assertRaises(ValueError,learning.configure,p,dict(enabled=True,interval_hours=1,hours=24))
 def test_compare(self):
  class M:
   def predict(self,x):return np.ones(len(x))
  rows=[(100+i*60,'a'*32,[float(i>=160)]*14,-1) for i in range(200)]
  r=learning.compare(rows,M(),M());self.assertEqual(r['decision'],'manual_review');self.assertEqual(r['disagreement'],0);self.assertTrue(r['drift_warning'])
