import unittest
from incident import investigate
class TestIncident(unittest.TestCase):
 def test_correlation(self):
  d='a'*32;s={'timestamp':100,'window_seconds':900,'devices':[{'device_id':d,'risk':50,'level':'MEDIUM','components':{'dns':20,'ml':30},'events':2}],'timeline':[{'device_id':d,'timestamp':99},{'device_id':d,'timestamp':98}],'unassigned_signatures':[],'unassigned_count':0,'truncated':False}
  r=investigate(s,d);self.assertEqual(r['cases'][0]['timeline'][0]['timestamp'],98);self.assertEqual(len(r['cases'][0]['hypotheses']),2);self.assertFalse(r['limited']);self.assertEqual(investigate(s,'b'*32)['cases'],[])
  s['timeline']=[];self.assertTrue(investigate(s)['limited'])
  with self.assertRaises(ValueError):investigate(s,'bad')
