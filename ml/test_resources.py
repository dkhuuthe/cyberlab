import unittest,tempfile,time
from pathlib import Path
import resources
class ResourceTests(unittest.TestCase):
 def test_rank(self):
  row={'id':'a','state':'online','checked':100,'metrics':{'cpu_percent':20,'ram_total_kib':100,'ram_available_kib':80}}
  self.assertEqual(resources.recommend([row],100)[0]['score'],80)
  self.assertEqual(resources.recommend([row],200),[])
 def test_history(self):
  with tempfile.TemporaryDirectory() as d:
   h=resources.History(Path(d)/'db');h.record([{'id':'a','state':'online','metrics':{'gpu':[{'vendor':'amd','power_w':30}]}}]);self.assertEqual(h.query('a')[0]['gpu'][0]['power_w'],30)
