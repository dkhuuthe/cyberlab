import unittest
import packet_broker as b
import packet_api as a
class PacketTests(unittest.TestCase):
 def test_valid(self):
  self.assertEqual(b.validate(dict(host='192.168.50.31',duration=60,port=8096,protocol=6,snaplen=256)),['192.168.50.31','60','8096','6','256'])
 def test_invalid(self):
  base=dict(host='192.168.50.31',duration=60,port=8096,protocol=6,snaplen=256)
  for k,v in [('host','192.168.2.84'),('host','192.168.50.1'),('duration',301),('port',65536),('protocol',1),('snaplen',65535),('duration',True)]:
   with self.subTest(k=k,v=v),self.assertRaises(ValueError):b.validate(dict(base,**{k:v}))
 def test_path(self):
  with self.assertRaises(ValueError):a.path('../etc/passwd')
