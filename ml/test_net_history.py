import unittest,tempfile
from pathlib import Path
from net_history import History
class TestHistory(unittest.TestCase):
 def test_observation(self):
  with tempfile.TemporaryDirectory() as d:
   h=History(Path(d)/'history.sqlite');f=dict(a_ip='192.168.50.10',b_ip='1.1.1.1',protocol=6,a_port=123,b_port=443,start_ms=1,end_ms=2,a_to_b_packets=1,b_to_a_packets=2,a_to_b_ip_bytes=40,b_to_a_ip_bytes=80)
   s=dict(timestamp=10000,status={'flows':'ok','tls':'ok'},data={'flows':[f,f],'tls':[dict(client_ip=f['a_ip'],destination_ip=f['b_ip'],sni='example.com',timestamp=9999)]})
   h.ingest(s,10000);h.ingest(s,10001);v=h.query(1,10001);self.assertEqual(v['flow_rows'],1);self.assertEqual(v['edges'][0]['a_to_b_bytes'],80);self.assertEqual(v['domains'][0]['domain'],'example.com');self.assertEqual(v['scope'],'first_observed_snapshot');self.assertEqual(h.query(1,14000)['flow_rows'],0)
   with self.assertRaises(ValueError):h.ingest(s,14000)
