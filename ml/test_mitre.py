import unittest
import mitre, analyst
from unittest.mock import patch
class MitreTests(unittest.TestCase):
 def test_candidate(self):
  e=dict(type='DNS_TUNNEL_HEURISTIC',weight=20,timestamp=1)
  r=mitre.candidates([e,e]);self.assertEqual(r[0]['technique'],'T1071.004');self.assertEqual(r[0]['count'],2);self.assertEqual(r[0]['status'],'candidate_only')
 def test_generic_not_mapped(self):
  self.assertEqual(mitre.candidates([dict(type='ML_ANOMALY',weight=30,timestamp=1),dict(type='DNS_DGA_HEURISTIC',weight=0,timestamp=1)]),[])
 def test_chain_prompt(self):
  import adaptive
  d='a'*32;s=dict(timestamp=1,devices=[dict(device_id=d,risk=20,components={'dns':20},events=1)],timeline=[dict(device_id=d,timestamp=1,type='DNS_DGA_HEURISTIC',weight=20,domain='private.example')],unassigned_count=0,truncated=False)
  with patch('analyst.request',side_effect=[{'data':[{'id':'small'}]},{'choices':[{'message':{'content':'ok'}}]}]) as req:
   c=adaptive.options('quick');c['chain']=True;self.assertEqual(analyst.narrative(s,'llamacpp','small',c),'ok');prompt=req.call_args.args[2]['messages'][0]['content'];self.assertIn('T1568.002',prompt);self.assertNotIn('private.example',prompt)
