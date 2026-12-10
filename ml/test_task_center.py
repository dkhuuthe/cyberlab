import unittest
import task_center
class TaskCenter(unittest.TestCase):
    def test_admin(self):
        r=task_center.snapshot('admin',{'state':'running','started':90,'kind':'train','secret':'x'},{},{},{},{'active':'x','sessions':[{'id':'x','state':'running','started':95,'host':'private'}]},100)
        self.assertEqual(len(r['tasks']),5);self.assertEqual(r['tasks'][0]['elapsed_seconds'],10);self.assertEqual(r['tasks'][-1]['elapsed_seconds'],5);self.assertNotIn('private',str(r));self.assertNotIn('secret',str(r))
    def test_viewer(self):
        r=task_center.snapshot('viewer',{}, {'kind':'dpi'}, {}, {}, None,100)
        self.assertEqual(len(r['tasks']),1)
    def test_capture_unavailable(self):
        self.assertEqual(task_center.snapshot('admin',{}, {}, {}, {},None,100)['tasks'][-1]['state'],'unavailable')
    def test_bad_state(self):
        self.assertEqual(task_center.row('x',{'state':'private','started':999},100)['state'],'unknown')
