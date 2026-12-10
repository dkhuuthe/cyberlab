import unittest,tempfile,json,os
from pathlib import Path
from unittest.mock import patch
import distributed,manager
class DistributedTest(unittest.TestCase):
 def test_profiles(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'profiles.json';p.write_text(json.dumps({'gpu':{'backend':'ollama','url':'https://gpu.example','api_key':'secret'}}))
   with patch.dict(os.environ,ML_SERVERS=str(p)):
    self.assertNotIn('secret',json.dumps(distributed.public()))
    with distributed.use('gpu'):
     self.assertEqual(distributed.profile('ollama')['url'],'https://gpu.example')
     self.assertEqual(manager.settings_name(),'llm-settings-gpu.json')
     with self.assertRaises(ValueError):distributed.profile('llamacpp')
    self.assertEqual(distributed.selected.get(),'local')
 def test_http_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'p';p.write_text(json.dumps({'gpu':{'backend':'ollama','url':'http://192.168.2.100:11434'}}))
   with patch.dict(os.environ,ML_SERVERS=str(p)):
    with self.assertRaises(ValueError):distributed.profiles()
