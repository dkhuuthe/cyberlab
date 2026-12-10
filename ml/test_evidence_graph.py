import unittest,tempfile
from pathlib import Path
import cases, investigation_lifecycle as l, evidence_graph as g
class Graph(unittest.TestCase):
 def test_graph(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); device='a'*32; c=cases.Store(p).create({'cases':[{'device_id':device,'timeline':[{'device_id':device,'type':'DNS'},{'device_id':'b'*32}],'hypotheses':[{'hypothesis':'Possible anomaly'}]}]},'test'); i=l.start(p,'security',{'evidence':{'devices':[{'device_id':device}]}});l.finish(p,i,{'state':'done'});l.link(p,dict(kind='security',id=i,case_id=c['id'],note='manual')); r=g.build(p,c['id']);self.assertEqual(len(r['nodes']),6);self.assertTrue(any(e['relation']=='exact_device_id' for e in r['edges']));self.assertTrue(any(n['kind']=='hypothesis' for n in r['nodes']))
 def test_invalid(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(ValueError):g.build(Path(d),'bad')
