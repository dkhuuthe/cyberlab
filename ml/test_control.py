import unittest,tempfile,importlib.util
from pathlib import Path
from unittest.mock import patch
from test_access import broker
class Control(unittest.TestCase):
 def test_persistence(self):
  t=dict(source='192.168.2.84',destination='192.168.50.31',protocol='tcp',port=8096)
  policy={'allowed':[t],'allow_permanent':True,'allow_internet_control':True}
  with tempfile.TemporaryDirectory() as d,patch.object(broker,'STATE',Path(d)/'state'),patch.object(broker,'policy_read',return_value=policy),patch.object(broker,'nft') as n:
   broker.handle(dict(t,action='permanent',minutes=1));self.assertEqual(broker.state_read()['permanent'],[t]);self.assertIn('access_in_tcp_perm { 192.168.2.84 . 192.168.50.31 . 8096 }',n.call_args.args[0]);self.assertNotIn('timeout',n.call_args.args[0])
   broker.handle({'action':'block_internet','source':'192.168.50.31'});self.assertEqual(broker.state_read()['blocked'],['192.168.50.31'])
   broker.handle(dict(t,action='revoke_permanent',minutes=1));self.assertEqual(broker.state_read()['permanent'],[])
   broker.handle({'action':'unblock_internet','source':'192.168.50.31'});self.assertEqual(broker.state_read()['blocked'],[])
 def test_denied(self):
  with patch.object(broker,'policy_read',return_value={'allowed':[]}),patch.object(broker,'nft') as n:
   with self.assertRaises(ValueError):broker.handle({'action':'block_internet','source':'192.168.50.31'})
   n.assert_not_called()
 def test_replay_revoked(self):
  t=dict(source='192.168.2.84',destination='192.168.50.31',protocol='tcp',port=22)
  self.assertNotIn('add element',broker.commands({'permanent':[t],'blocked':[]},{'allowed':[],'allow_permanent':True}))
 def test_patch(self):
  spec=importlib.util.spec_from_file_location('fw',Path(__file__).parent.parent/'access-broker/patch-v0606.py');fw=importlib.util.module_from_spec(spec);spec.loader.exec_module(fw)
  s='\n'.join(['set '+n+' { }' for n in broker.SETS]+['set protected_networks {']+[f'ip daddr @{n} accept' for n in broker.SETS for _ in range(3)]+['iifname "wlan0" oifname "eth0" meta nfproto ipv4 counter accept','iifname "eth0" oifname "wlan0" ip daddr 192.168.50.0/24 ct state established,related counter accept'])
  r=fw.patch(s);self.assertIn('@internet_blocked counter drop',r);self.assertEqual(r.count('@access_in_tcp_perm accept'),3)
  with self.assertRaises(ValueError):fw.patch(r)
