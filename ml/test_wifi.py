import unittest,tempfile,time,json
from pathlib import Path
import wifi_soc as w
class Tests(unittest.TestCase):
 def test_snapshot(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'s';d={'timestamp':100,'status':'ok','interface':'wlan0','mode':'AP','station_count':1,'stations':[{'mac':'00:11:22:33:44:55','signal_dbm':-40}]};p.write_text(json.dumps(d));self.assertEqual(w.read(p,100)['stations'][0]['signal_health'],'good');self.assertEqual(w.read(p,161)['status'],'stale');d['station_count']=2;p.write_text(json.dumps(d));self.assertEqual(w.read(p,100)['status'],'unavailable')
 def test_history(self):
  with tempfile.TemporaryDirectory() as t:
   s=w.Store(Path(t));d={'timestamp':int(time.time()),'status':'ok','stations':[],'station_count':0};s.tick(d);s.tick(d);self.assertEqual(len(s.history(1)['rows']),1);self.assertRaises(ValueError,s.history,169)
 def test_identity(self):
  d={'stations':[{'mac':'00:11:22:33:44:55'}]};r=w.enrich(d,{},b'x'*32)['stations'][0];self.assertEqual(len(r['device_id']),32);self.assertIsNone(r['hostname'])
