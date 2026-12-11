import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import graph_analyst as g, investigation_lifecycle as l, unified_investigations as c
class GraphAnalyst(unittest.TestCase):
 def test_privacy(self):
  b=g.briefing(dict(nodes=[dict(id='secret',kind='case',label='private hostname',note='secret'),dict(id='e',kind='observation',label='SIGNATURE_MATCH')],edges=[dict(source='secret',target='e',relation='recorded_for')],limited=False))
  self.assertNotIn('secret',str(b));self.assertNotIn('private',str(b));self.assertEqual(b['nodes'][1]['event'],'SIGNATURE_MATCH')
 def test_partial(self):
  with patch('analyst.models',return_value=['m']),patch('distributed.request',return_value={'response':'unfinished','done_reason':'length'}):
   self.assertEqual(g.narrative({},'ollama','m',dict(max_tokens=256,timeout=60))['state'],'partial')
 def test_complete(self):
  with patch('analyst.models',return_value=['m']),patch('distributed.request',return_value={'response':'review\nEND_REPORT','done_reason':'stop'}):
   self.assertEqual(g.narrative({},'ollama','m',dict(max_tokens=256,timeout=60))['state'],'done')
 def test_recovery(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);i=l.start(p,'graph',{'evidence':{}});l.recover(p);self.assertEqual(c.query(p,'graph',i)['state'],'interrupted')
