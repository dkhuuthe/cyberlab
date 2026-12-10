import unittest, tempfile, struct, pathlib, sys, types
for n in ('packet_api','analyst','distributed'):sys.modules[n]=types.ModuleType(n)
import packet_broker,payload_intel
class Tests(unittest.TestCase):
 def test_snap(self):
  for n in (1500,2048,4096):self.assertEqual(packet_broker.validate(dict(host='192.168.50.31',duration=30,port=8888,protocol=6,snaplen=n))[-1],str(n))
  with self.assertRaises(ValueError):packet_broker.validate(dict(host='192.168.50.31',duration=30,port=8888,protocol=6,snaplen=65535))
 def test_quality(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'capture.pcap'
   for snap,n in ((1500,1500),(2048,1514),(4096,1514)):
    p.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,snap,1)+struct.pack('<IIII',1,0,n,1514)+bytes(n))
    q=payload_intel.quality(p);self.assertEqual(q['truncated'],int(n<1514));self.assertEqual(q['snaplen'],snap)
if __name__=='__main__':unittest.main()
