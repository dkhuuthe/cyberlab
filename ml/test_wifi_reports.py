import unittest,tempfile
from pathlib import Path
from wifi_reports import Store
class Reports(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.s=Store(self.root)
    def start(self):return self.s.start({'devices':[]},'llamacpp','gemma','local','deep')
    def test_persistence(self):
        i=self.start();self.s.finish(i,{'state':'done','text':'Tiếng Việt','metrics':{'report_complete':True}});self.assertEqual(Store(self.root).get(i)['text'],'Tiếng Việt');self.assertNotIn('text',self.s.list()['rows'][0])
    def test_partial(self):
        i=self.start();self.s.finish(i,{'state':'partial','text':'partial'});self.assertEqual(self.s.get(i)['state'],'partial')
    def test_recover(self):
        i=self.start();self.s.recover();self.assertEqual(self.s.get(i)['state'],'interrupted');self.assertEqual(self.s.get(i)['evidence'],{'devices':[]})
    def test_invalid(self):
        with self.assertRaises(ValueError):self.s.get('../bad')
        self.assertIsNone(self.s.get('0'*32))
    def test_duplicate_finish(self):
        i=self.start();self.s.finish(i,{'state':'failed'});
        with self.assertRaises(ValueError):self.s.finish(i,{'state':'done'})
