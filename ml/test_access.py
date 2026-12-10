import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent/"access-broker"))
import unittest,importlib.util,tempfile
from pathlib import Path
import access
spec=importlib.util.spec_from_file_location('broker',Path(__file__).parent.parent/'access-broker/broker.py');broker=importlib.util.module_from_spec(spec);spec.loader.exec_module(broker)
class AccessTest(unittest.TestCase):
 def test_policy(self):
  t=dict(source='192.168.50.10',destination='192.168.2.100',protocol='tcp',port=443);p={'allowed':[t]};v=dict(t,action='open',minutes=15)
  self.assertEqual(broker.validate(v,p),('192.168.50.10','192.168.2.100','tcp',443,15))
  for k,x in [('destination','192.168.2.98'),('port',22),('minutes',61),('source','192.168.50.1'),('protocol','tcp;flush')]:
   with self.assertRaises(ValueError):broker.validate(dict(v,**{k:x}),p)
 def test_alias(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'aliases';p.write_text('{"192.168.2.100":"nas"}');n=[{'ip':'192.168.2.100'}];access.names({},n,b'x',p);self.assertEqual(n[0]['hostname'],'nas')
 def test_inbound(self):
  from unittest.mock import patch
  t=dict(source='192.168.2.84',destination='192.168.50.31',protocol='tcp',port=22);v=dict(t,action='open',minutes=15,direction='inbound')
  self.assertEqual(broker.validate(v,{'allowed':[t]})[:4],tuple(t.values()))
  with self.assertRaises(ValueError):broker.validate(dict(v,direction='outbound'),{'allowed':[t]})
  with self.assertRaises(ValueError):broker.validate(v,{'allowed':[]})
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'policy';p.write_text(__import__('json').dumps({'allowed':[t]}))
   with patch.object(broker,'CONFIG',p),patch.object(broker,'nft',return_value='') as nft:
    self.assertTrue(broker.handle(v)['ok']);self.assertIn('access_in_tcp',nft.call_args.args[0]);broker.handle({'action':'status'});self.assertEqual(nft.call_count,5)
 def test_firewall_candidate(self):
  spec=importlib.util.spec_from_file_location('fw',Path(__file__).parent.parent/'access-broker/patch-firewall.py');fw=importlib.util.module_from_spec(spec);spec.loader.exec_module(fw)
  s='set protected_networks {\nchain prerouting_guard {\niifname "wlan0" ip daddr @protected_networks counter drop\nchain input_guard {\nchain forward_guard {\niifname "eth0" oifname "wlan0" ip saddr 192.168.2.0/24 drop\n'
  r=fw.patch(s);self.assertIn('ct direction reply',r);self.assertIn('ct direction original',r);self.assertLess(r.index('@access_in_tcp accept'),r.index('ip daddr @protected_networks counter drop'))
  with self.assertRaises(ValueError):fw.patch(r)
