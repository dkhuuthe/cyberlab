import tempfile,unittest
from pathlib import Path
import cases,response_control,response_ai
class ControlTest(unittest.TestCase):
 def test_workflow(self):
  with tempfile.TemporaryDirectory() as t:
   root=Path(t); c=cases.Store(root).create({'cases':[{'device_id':'x','signals':['ml'],'risk':30}]},'Test'); s=response_control.Store(root)
   s.save(dict(state='done',job_id='job',case_id=c['id'],case_revision=1,plan=response_ai.validate(dict(action='review_model',reason='review',impact='none'))))
   def change(a,r):return s.change(dict(id='job',revision=r,action=a,note='test'))
   self.assertFalse(change('dry_run',1)['network_changes'])
   with self.assertRaises(ValueError):change('execute',1)
   self.assertEqual(change('propose',1)['state'],'PENDING')
   with self.assertRaises(response_control.Conflict):change('approve',1)
   self.assertEqual(change('approve',2)['state'],'APPROVED')
   self.assertEqual(change('execute',3)['state'],'EXECUTED')
   self.assertEqual(change('verify',4)['state'],'VERIFIED')
   self.assertEqual(change('rollback',5)['state'],'ROLLED_BACK')
   self.assertEqual(len(response_control.Store(root).get()['audit']),5)
 def test_denied(self):
  with tempfile.TemporaryDirectory() as t:
   with self.assertRaises(ValueError):response_control.Store(Path(t)).save(dict(state='done',plan=dict(action='shell',reason='x',impact='x')))
