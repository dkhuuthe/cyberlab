import unittest,tempfile,struct,json
from pathlib import Path
from unittest.mock import patch
import payload_intel as p
class PayloadTests(unittest.TestCase):
 def test_quality(self):
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/'a';f.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,1500,1)+struct.pack('<IIII',1,0,3,5)+b'abc');q=p.quality(f);self.assertEqual(q['truncated'],1);self.assertEqual(q['complete_percent'],0)
   f.write_bytes(f.read_bytes()[:-1]);self.assertRaises(ValueError,p.quality,f)
 def test_allowlist(self):
  v=dict(rows=[dict(protocol='secret',partial=True,bytes=65536)],findings=[dict(rule_id=1,stream=1,direction=0,severity='LOW',scope='stream',offset=0,length=1,payload='secret')],stream_count=1,inspected_bytes=65536,skipped_segments=0,capped=False)
  b=p.evidence(v,dict(packets=1,truncated=0,snaplen=1500));self.assertNotIn('secret',json.dumps(b));self.assertEqual(b['at_buffer_limit'],1)
  with patch('analyst.models',return_value=['test']),patch('distributed.request',return_value={'response':'ok'}) as req:
   self.assertEqual(p.narrative(b,'ollama','test',dict(evidence_limit=6,max_tokens=256,timeout=300)),'ok');self.assertNotIn('secret',str(req.call_args))
 def test_history(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);self.assertEqual(p.history(root),[])
   with patch('packet_api.dpi',return_value=dict(rows=[],findings=[],stream_count=0,inspected_bytes=0,skipped_segments=0,capped=False)),patch('packet_api.path'),patch('payload_intel.quality',return_value=dict(packets=0,truncated=0,snaplen=1500)):
    p.collect(root,'a'*32);self.assertEqual(len(p.history(root)),1)
 def test_finish_reason(self):
  b={'findings':[],'packets':10};m={}
  with patch('analyst.models',return_value=['test']),patch('distributed.request',return_value={'choices':[{'message':{'content':'partial'},'finish_reason':'length'}],'usage':{'completion_tokens':256}}):
   p.narrative(b,'llamacpp','test',dict(mode='quick',evidence_limit=6,max_tokens=256,timeout=300),m)
  self.assertTrue(m['output_truncated']);self.assertTrue(m['output_limit_reached'])
