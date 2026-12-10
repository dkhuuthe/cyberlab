import unittest,network,hmac,hashlib
class Network(unittest.TestCase):
 def test_pairs(self):
  f=dict(a_ip='8.8.8.8',b_ip='192.168.50.10',protocol=6,a_port=443,b_port=1234,start_ms=1,end_ms=2,a_to_b_packets=2,b_to_a_packets=1,a_to_b_ip_bytes=200,b_to_a_ip_bytes=100)
  mac='aa:bb:cc:dd:ee:ff';key=b'x'*32;ident=hmac.new(key,mac.encode(),hashlib.sha256).hexdigest()[:32]
  d=dict(mac=mac,ip=f['b_ip'],snapshot_timestamp=100,last_seen=99)
  s=dict(timestamp=100,data=dict(flows=[f,f,{}],devices=[d]))
  r=network.build(s,dict(timestamp=100,devices=[dict(device_id=ident,risk=70,level='HIGH')]),key)
  self.assertEqual((r['invalid'],r['duplicates']),(1,1));self.assertEqual(r['edges'][0]['a_to_b_bytes'],100);self.assertEqual(r['nodes'][0]['level'],'HIGH')
  s['data']['devices'].append(dict(d,mac='aa:bb:cc:dd:ee:01'));self.assertEqual(network.build(s,{},key)['nodes'][0]['identity'],'ambiguous')
 def test_empty(self):
  self.assertEqual(network.build({}, {}, b'x'*32)['edges'],[])
