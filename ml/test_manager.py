import unittest,tempfile
from unittest.mock import patch
import manager,distributed
class ManagerTest(unittest.TestCase):
 def test_save(self):
  with tempfile.TemporaryDirectory() as d,patch('analyst.models',return_value=['small']),patch('distributed.profiles',side_effect=PermissionError('registry')),distributed.use('local'):
   v=dict(manager.DEFAULT,model='small');manager.save(d,v);self.assertEqual(manager.settings(d),v)
   with self.assertRaises(ValueError):manager.save(d,dict(v,threads=99))
 def test_router(self):
  with patch('analyst.request',side_effect=[{'data':[{'id':'small','status':{'value':'unloaded'}}]},{'success':True}]) as r:
   manager.lifecycle('llamacpp','small','load');r.assert_called_with('llamacpp','/models/load',{'model':'small'})
 def test_unknown(self):
  with patch('manager.registry',return_value={'lifecycle':True,'models':[]}):
   with self.assertRaises(ValueError):manager.lifecycle('llamacpp','missing','load')
