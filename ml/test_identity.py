import unittest, hashlib,hmac
from identity import resolve,enrich
class TestIdentity(unittest.TestCase):
 def test_current(self):
  key=b'x'*32;m='aa:bb:cc:dd:ee:ff';d=hmac.new(key,m.encode(),hashlib.sha256).hexdigest()[:32]
  s={'timestamp':100,'status':{'devices':'ok'},'data':{'devices':[{'mac':m,'ip':'192.168.50.31','snapshot_timestamp':100,'last_seen':99}],'profiles':[{'mac':m,'hostname':'jellyfin','last_ack_ip':'192.168.50.31','ack_timestamp':90,'lease_seconds':60,'snapshot_timestamp':100}]}}
  r=resolve(s,key,100);self.assertEqual(r[d]['mac'],m);self.assertEqual(r[d]['hostname'],'jellyfin');self.assertEqual(resolve(s,key,131),{})
  self.assertIsNone(enrich({'cases':[{'device_id':'x'}]},r)['cases'][0]['mac'])
  s['data']['devices'].append(dict(s['data']['devices'][0],mac='aa:bb:cc:dd:ee:01'));self.assertEqual(resolve(s,key,100),{})
