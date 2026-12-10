import unittest
from attack_chain import analyze
class ChainTests(unittest.TestCase):
 def snapshot(self,t=2):
  d='a'*32
  return dict(timestamp=10,window_seconds=900,truncated=False,unassigned_signatures=[],unassigned_count=0,devices=[dict(device_id=d,risk=50,level='MEDIUM',components={'dns':20,'ml':30},events=2)],timeline=[dict(device_id=d,timestamp=1,category='dns',type='DNS_QUERY_BURST',weight=20),dict(device_id=d,timestamp=t,category='ml',type='ML_ANOMALY',weight=30)])
 def test_order(self):self.assertEqual(analyze(self.snapshot())['cases'][0]['links'][0]['gap_seconds'],1)
 def test_tie(self):self.assertEqual(analyze(self.snapshot(1))['cases'][0]['links'],[])
 def test_filter(self):self.assertEqual(analyze(self.snapshot(),'b'*32)['cases'],[])
 def test_partial(self):
  s=self.snapshot();s['truncated']=True;self.assertTrue(analyze(s)['limited'])
