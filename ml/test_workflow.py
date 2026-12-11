import unittest,tempfile
from pathlib import Path
import cases,workflow
class TestWorkflow(unittest.TestCase):
 def test_lifecycle(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);i=cases.Store(root).create({'cases':[{'device_id':'a'*32}]},'Lab')['id'];s=workflow.Store(root)
   self.assertIsNone(s.get(i)['workflow']);s.change(dict(case_id=i,revision=0,action='start',playbook='dns'))
   v=dict(case_id=i,revision=1,action='update',step=0,state='done',note='Reviewed',reference='rule 12')
   self.assertEqual(s.change(v)['workflow']['revision'],2)
   with self.assertRaises(workflow.Conflict):s.change(v)
   self.assertEqual(workflow.Store(root).get(i)['workflow']['steps'][0]['state'],'done')
