import unittest,tempfile,json
from pathlib import Path
import numpy as np
import advanced
class TestAdvanced(unittest.TestCase):
 def test_drift(self):
  x=np.zeros((100,14)); z=np.ones((20,14)); self.assertEqual(advanced.drift(x,z)['tx_packets']['ks_distance'],1);self.assertEqual(advanced.drift(x,x)['tx_packets']['psi'],0)
 def test_metrics(self):
  self.assertIsNone(advanced.metrics([-1,0],[1,0])['metrics']);self.assertEqual(advanced.metrics([0,1],[0,1])['metrics']['f1'],1)
 def test_approval(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'learning-review.json').write_text(json.dumps({'state':'review_required'}));(p/'model.json').write_text(json.dumps({'model_sha256':'abc'}));self.assertRaises(OSError,advanced.require_approval,p);advanced.review(p,'approved');advanced.require_approval(p);advanced.review(p,'rejected');self.assertRaises(ValueError,advanced.require_approval,p)
