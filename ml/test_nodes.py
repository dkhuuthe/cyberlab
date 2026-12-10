import unittest,tempfile,os,json
from pathlib import Path
from unittest.mock import patch
import nodes
class NodeTests(unittest.TestCase):
 def test_registry(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'nodes.json'; v={'gpu01':{'url':'http://127.0.0.1:18191','token':'a'*64}}
   with patch.dict(os.environ,{'ML_NODES':str(p)}):
    p.write_text(json.dumps(v));self.assertEqual(nodes.profiles(),v)
    v['gpu01']['url']='http://192.168.2.100:18190';p.write_text(json.dumps(v))
    with self.assertRaises(ValueError):nodes.profiles()
 def test_failure_no_secret(self):
  with patch('urllib.request.build_opener',side_effect=OSError('secret')):
   v=nodes.poll(('gpu01',{'url':'http://127.0.0.1:18191','token':'secret'}));self.assertEqual(v['state'],'unreachable');self.assertNotIn('secret',str(v))
