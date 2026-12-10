import unittest
from wifi_soc import derive
class Channel(unittest.TestCase):
 def test_delta(self):
  a=dict(timestamp=100,status='ok',stations=[],frequency_mhz=2462,survey_status='ok',channel_time_ms=1000,channel_busy_ms=200)
  b=dict(a,timestamp=115,channel_time_ms=16000,channel_busy_ms=3200)
  self.assertEqual(derive([a,b])[0][-1]['channel_utilization'],20)
  self.assertIsNone(derive([a,dict(b,frequency_mhz=2412)])[0][-1]['channel_utilization'])
  self.assertIsNone(derive([a,dict(b,channel_time_ms=1)])[0][-1]['channel_utilization'])
