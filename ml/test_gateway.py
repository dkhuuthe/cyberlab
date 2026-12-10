import unittest,tempfile,json
from pathlib import Path
from unittest.mock import patch
from test_access import broker
g=broker.gateway
R=dict(id='jellyfin',source='192.168.2.0/24',destination='192.168.50.31',protocol='tcp',listen_port=8096,destination_port=8096)
O=[{'rule':{'chain':'prerouting_guard','handle':28,'expr':[{'match':{'right':'@protected_networks'}},{'drop':None}]}},{'rule':{'chain':'forward_guard','handle':49,'expr':[{'match':{'right':{'prefix':{'addr':'192.168.2.0','len':24}}}},{'drop':None}]}}]
class Gateway(unittest.TestCase):
 def test_policy(self):
  with tempfile.TemporaryDirectory() as d,patch.object(g,'POLICY',Path(d)/'p'):
   for r in [dict(R,source='0.0.0.0/0'),dict(R,destination='192.168.50.1'),dict(R,listen_port=8088),dict(R,id='x;drop'),dict(R,destination_port=True)]:
    g.POLICY.write_text(json.dumps([r]));self.assertRaises(ValueError,g.policies)
   g.POLICY.write_text(json.dumps([R]));self.assertEqual(g.policies(),[R])
 def test_rules(self):
  s=g.build([R],O);self.assertIn('ct original proto-dst 8096',s);self.assertIn('position 28',s);self.assertIn('position 49',s);self.assertIn('ct direction reply',s);self.assertNotIn('flush table',s)
 def test_missing_anchor(self):self.assertRaises(ValueError,g.build,[R],[])
 def test_manual_conflict(self):self.assertRaises(ValueError,g.build,[R],O+[{'chain':{'name':'gateway_dnat'}}])
 def test_disable(self):
  self.assertIn('delete chain inet cyberlab cl_publish_dnat',g.build([],O+[{'chain':{'name':g.CHAIN}}]))
 def test_unapproved(self):
  with patch.object(g,'policies',return_value=[R]),patch.object(g,'selected',return_value=set()):self.assertRaises(ValueError,g.handle,{'action':'gateway_enable','id':'other'})
