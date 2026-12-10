import unittest,json,tempfile
from pathlib import Path
from unittest.mock import patch
from test_access import broker
class PolicyTests(unittest.TestCase):
 def setUp(self):
  self.t=dict(source='192.168.2.84',destination='192.168.50.31',protocol='tcp',port=22)
 def test_renew(self):
  with patch.object(broker,'policy_read',return_value={'allowed':[self.t]}),patch.object(broker,'nft') as n:
   broker.handle(dict(self.t,action='renew',minutes=15));self.assertIn('delete element',n.call_args.args[0]);self.assertIn('add element',n.call_args.args[0])
 def test_close_removed_policy(self):
  with patch.object(broker,'nft') as n:broker.handle(dict(self.t,action='close',minutes=1));self.assertIn('delete element',n.call_args.args[0])
 def test_no_unapproved_renew(self):
  with patch.object(broker,'policy_read',return_value={'allowed':[]}),patch.object(broker,'nft') as n:
   with self.assertRaises(ValueError):broker.handle(dict(self.t,action='renew',minutes=15))
   n.assert_not_called()
 def test_json(self):
  from types import SimpleNamespace
  r={'nftables':[{'set':{'elem':[{'elem':{'val':{'concat':['192.168.2.84','192.168.50.31',22]},'expires':42}}]}}]}
  with patch.object(broker.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=json.dumps(r))):self.assertEqual(broker.active_rows()[0]['expires_seconds'],42)
 def test_policy_extra_field(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'p';p.write_text(json.dumps({'allowed':[dict(self.t,direction='inbound')]}))
   with patch.object(broker,'CONFIG',p),self.assertRaises(ValueError):broker.policy_read()
 def test_range(self):
  t=dict(self.t);del t['port'];t.update(port_min=8000,port_max=8999)
  for port in (8000,8081,8096,8443,8999):
   self.assertEqual(broker.validate(dict(self.t,port=port,action='open',minutes=15),{'allowed':[t]})[3],port)
  for change in ({'port':7999},{'port':9000},{'protocol':'udp'},{'source':'192.168.2.85'},{'destination':'192.168.50.32'}):
   with self.assertRaises(ValueError):broker.validate(dict(dict(self.t,port=8096,action='open',minutes=15),**change),{'allowed':[t]})
 def test_range_file(self):
  t=dict(self.t);del t['port'];t.update(port_min=8000,port_max=8999)
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'p';p.write_text(json.dumps({'allowed':[self.t,t]}))
   with patch.object(broker,'CONFIG',p),patch.object(broker,'nft') as n:
    broker.handle(dict(self.t,port=8096,action='open',minutes=15));self.assertIn('192.168.2.84 . 192.168.50.31 . 8096 timeout 15m',n.call_args.args[0])
    for change in ({'port_min':0},{'port_max':65536},{'port_min':9000},{'port_min':True},{'source':'192.168.2.98'}):
     p.write_text(json.dumps({'allowed':[dict(t,**change)]}))
     with self.assertRaises(ValueError):broker.policy_read()
