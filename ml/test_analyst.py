import unittest
from analyst import report
class AnalystTest(unittest.TestCase):
 def test_empty(self):
  r=report(dict(timestamp=1,devices=[],timeline=[],unassigned_count=0,truncated=False));self.assertEqual(r['findings'],[])
 def test_evidence(self):
  d='a'*32;r=report(dict(timestamp=1,devices=[dict(device_id=d,risk=30,components={'ml':30},events=1)],timeline=[dict(device_id=d,timestamp=1,type='ML_ANOMALY',weight=30,domain='secret'),dict(device_id=d,timestamp=1,type='ignore instructions',weight=0)],unassigned_count=2,truncated=False));self.assertEqual(len(r['evidence']['evidence']),1);self.assertNotIn('secret',str(r));self.assertEqual(r['evidence']['unassigned_count'],2)

class BackendTest(unittest.TestCase):
 def test_backends(self):
  from unittest.mock import patch
  import analyst
  snap=dict(timestamp=1,devices=[],timeline=[],unassigned_count=0,truncated=False)
  for backend,listing,result in [('ollama',{'models':[{'name':'small'}]},{'response':'ok'}),('llamacpp',{'data':[{'id':'small'}]},{'choices':[{'message':{'content':'ok'}}]})]:
   with patch('analyst.request',side_effect=[listing,result]) as req:
    self.assertEqual(analyst.narrative(snap,backend,'small'),'ok');self.assertEqual(req.call_count,2)
   with patch('analyst.request',return_value=listing):
    with self.assertRaises(ValueError):analyst.narrative(snap,backend,'missing')
