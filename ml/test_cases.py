import unittest,tempfile
from pathlib import Path
from cases import Store,Conflict
from identity import enrich,monitor
class TestCases(unittest.TestCase):
 def test_lifecycle(self):
  with tempfile.TemporaryDirectory() as t:
   s=Store(Path(t));r={'cases':[{'device_id':'a'*32,'hostname':'test'}]};v=s.create(r,'test');self.assertEqual(v['state'],'OPEN');r['cases'][0]['hostname']='changed';u=s.update({'id':v['id'],'revision':1,'state':'CLOSED','note':'checked'});self.assertEqual(u['evidence']['cases'][0]['hostname'],'test');self.assertEqual(len(u['notes']),1);self.assertEqual(Store(Path(t)).get(v['id'])['state'],'CLOSED');self.assertRaises(Conflict,s.update,{'id':v['id'],'revision':1,'state':'OPEN'})
 def test_live_copy(self):
  r={'rows':[{'device_id':'x'}]};v=enrich(r,{'x':{'hostname':'host'}});self.assertEqual(v['rows'][0]['hostname'],'host');self.assertNotIn('hostname',r['rows'][0]);self.assertEqual(monitor({'data':{'flows':[{'a_ip':'1.1.1.1'}]}},{},b'x'*32)['data']['flows'],[{'a_ip':'1.1.1.1'}])
