import unittest,tempfile
from pathlib import Path
import cases,incident_response as ir
class ResponseTest(unittest.TestCase):
 def test_workflow(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); case=cases.Store(root).create({'cases':[{'device_id':'a'*32,'signals':['dns']}]},'test'); s=ir.Store(root)
   p=s.change({'action':'propose','case_id':case['id']}); self.assertEqual(p['state'],'PENDING')
   self.assertEqual(s.change({'action':'approve','id':p['id'],'revision':1,'note':'reviewed'})['state'],'APPROVED')
   with self.assertRaises(ir.Conflict):s.change({'action':'reject','id':p['id'],'revision':1,'note':'stale'})
   self.assertEqual(s.change({'action':'verify','id':p['id'],'revision':2,'note':'manual check'})['state'],'VERIFIED');self.assertEqual(len(s.get()['audit']),3)
 def test_duplicate_and_case_list(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);case=cases.Store(root).create({'cases':[{'device_id':'a'*32,'signals':['ml']}]},'ML review');s=ir.Store(root)
   p=s.change({'action':'propose','case_id':case['id']});q=s.change({'action':'propose','case_id':case['id']})
   self.assertEqual(p['id'],q['id']);self.assertTrue(q['reused']);self.assertEqual(len(s.get()['proposals']),1);self.assertEqual(s.get()['cases'][0]['title'],'ML review')
   with self.assertRaises(ValueError):s.change({'action':'approve','id':p['id'],'revision':1,'note':' '})
