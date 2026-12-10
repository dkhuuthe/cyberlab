import unittest,io,urllib.error
from unittest.mock import patch
import runtime
class RuntimeTest(unittest.TestCase):
 def test_router(self):
  with patch('distributed.request',side_effect=[{'status':'ok'},{'data':[{'id':'gemma','status':{'value':'loaded'}},{'id':'other','status':{'value':'unloaded','failed':True}}]}]):
   v=runtime.poll(('remote',{'backend':'llamacpp','node_id':'gpu01'}));self.assertEqual(v['models'][0]['state'],'loaded');self.assertEqual(v['models'][1]['state'],'error');self.assertEqual(v['node_id'],'gpu01')
 def test_ollama(self):
  with patch('distributed.request',side_effect=[{'models':[{'name':'a'},{'name':'b'}]},{'models':[{'name':'b'}]}]):
   self.assertEqual(runtime.poll(('remote',{'backend':'ollama'}))['models'],[{'id':'a','state':'unloaded'},{'id':'b','state':'loaded'}])
 def test_error(self):
  e=urllib.error.HTTPError('http://localhost',400,'bad',{},io.BytesIO(b'{"error":{"message":"model is not loaded secret"}}'));self.assertEqual(runtime.describe_error(e),'HTTP 400: Model is not loaded')
 def test_unknown(self):
  with patch('distributed.request',side_effect=[{'status':'ok'},None,{'data':[{'id':'a'}]}]):
   self.assertEqual(runtime.poll(('remote',{'backend':'llamacpp'}))['models'][0]['state'],'unknown')
