import unittest
from wifi_soc import derive
M='00:11:22:33:44:55'
def sample(t,connected=100,bytes=1000,status='ok',present=True):
 return dict(timestamp=t,status=status,station_count=int(present),stations=[dict(mac=M,connected_seconds=connected,tx_bytes=bytes,signal_dbm=-40)] if present else [])
class Events(unittest.TestCase):
 def test_delta(self):
  rows,_=derive([sample(100),sample(115,115,1501000)],M);self.assertAlmostEqual(rows[-1]['tx_throughput'],.8)
 def test_reset(self):
  rows,e=derive([sample(100),sample(115,2,1)],M);self.assertIsNone(rows[-1]['tx_throughput']);self.assertEqual(e[-1]['type'],'STATION_SESSION_RESET')
 def test_gap(self):
  rows,e=derive([sample(100),sample(200,present=False)],M);self.assertEqual(e,[]);self.assertIsNone(rows[-1]['tx_throughput'])
 def test_events(self):
  _,e=derive([sample(100),sample(115,present=False),sample(130)],M);self.assertEqual([x['type'] for x in e],['STATION_NOT_OBSERVED','STATION_OBSERVED'])
 def test_outage(self):
  _,e=derive([sample(100),sample(115,status='hardware_missing',present=False)],M);self.assertEqual([x['type'] for x in e],['AP_STATUS_hardware_missing'])
