import unittest
from unittest.mock import patch
import adaptive,analyst,distributed
class AdaptiveTest(unittest.TestCase):
 def test_modes(self):
  self.assertEqual(adaptive.options('quick')['timeout'],300)
  self.assertEqual(adaptive.options('deep',timeout=600)['max_tokens'],1024)
  for x in (True,59,1801,'600'):
   with self.assertRaises(ValueError):adaptive.options('quick',timeout=x)
  with self.assertRaises(ValueError):adaptive.options('bad')
 def test_compact(self):
  b={'devices':[{'device_id':str(i),'risk':i} for i in range(10)],'evidence':[{'device_id':str(i),'weight':i,'timestamp':1} for i in range(10)],'limited':False}
  r=adaptive.compact(b,adaptive.options('quick'));self.assertEqual(len(r['devices']),3);self.assertEqual(r['devices'][0]['risk'],9);self.assertTrue(r['limited']);self.assertEqual(len(r['evidence']),3)
 def test_request(self):
  snap=dict(timestamp=1,devices=[],timeline=[],unassigned_count=0,truncated=False)
  with patch('analyst.request',side_effect=[{'data':[{'id':'small'}]},{'choices':[{'message':{'content':'ok'}}],'usage':{'prompt_tokens':100,'completion_tokens':2}}]) as req:
   m={};self.assertEqual(analyst.narrative(snap,'llamacpp','small',adaptive.options('quick'),m),'ok');self.assertEqual(req.call_args.kwargs['timeout'],300);self.assertEqual(req.call_args.args[2]['max_tokens'],256);self.assertEqual(m['prompt_tokens'],100)
 def test_transport(self):
  with patch('distributed.urllib.request.build_opener') as build:
   opener=build.return_value;opener.open.return_value.__enter__.return_value.read.return_value=b'{}'
   distributed.request('llamacpp','/health');self.assertEqual(opener.open.call_args.kwargs['timeout'],3)
   distributed.request('llamacpp','/v1/chat/completions',{},timeout=900);self.assertEqual(opener.open.call_args.kwargs['timeout'],900)
