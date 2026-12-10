import unittest,hashlib,hmac
from wifi_risk import fuse
class Fusion(unittest.TestCase):
 def setUp(self):
  self.key=b'x'*32; self.mac='00:11:22:33:44:55'; self.id=hmac.new(self.key,self.mac.encode(),hashlib.sha256).hexdigest()[:32]
  self.report={'timestamp':115,'devices':[{'device_id':self.id,'risk':40,'level':'MEDIUM'}]}
  self.a=dict(timestamp=100,status='ok',frequency_mhz=2462,survey_status='ok',channel_time_ms=1000,channel_busy_ms=200,stations=[dict(mac=self.mac,signal_dbm=-40,connected_seconds=100,tx_retries=0,tx_failed=0)])
  self.b=dict(self.a,timestamp=115,channel_time_ms=16000,channel_busy_ms=13700,stations=[dict(self.a['stations'][0],connected_seconds=115,tx_retries=300,tx_failed=0)])
 def test_fusion(self):
  x=fuse(self.report,self.b,self.a,self.key);self.assertEqual(x['wifi_channel']['utilization'],90);self.assertEqual(x['devices'][0]['risk'],40);self.assertEqual(x['devices'][0]['wifi_link'],'MEDIUM');self.assertNotIn('wifi_link',self.report['devices'][0])
 def test_stale(self):self.assertEqual(fuse(dict(self.report,timestamp=200),self.b,self.a,self.key)['wifi_stations'],[])
 def test_missing_survey(self):self.assertIsNone(fuse(self.report,dict(self.b,survey_status='unavailable'),self.a,self.key)['wifi_channel']['utilization'])
 def test_reset(self):self.assertIsNone(fuse(self.report,dict(self.b,stations=[dict(self.b['stations'][0],connected_seconds=1)]),self.a,self.key)['wifi_stations'][0]['retry_per_sec'])
 def test_no_security_evidence(self):self.assertIsNone(fuse(dict(self.report,devices=[]),self.b,self.a,self.key)['wifi_stations'][0]['security_risk'])
 def test_shared_channel(self):
  b=dict(self.b,stations=[dict(self.b['stations'][0],tx_retries=0)]);self.assertEqual(fuse(self.report,b,self.a,self.key)['wifi_stations'][0]['link_risk'],'LOW')
