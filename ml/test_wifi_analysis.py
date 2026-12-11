from contextlib import closing
import unittest,tempfile,time,json,sqlite3
from pathlib import Path
from unittest.mock import patch
import wifi_analysis as w
class Analysis(unittest.TestCase):
 def test_privacy(self):
  b=w.briefing(dict(timestamp=1,wifi_channel={'utilization':50},wifi_stations=[dict(device_id='a'*32,mac='secret',hostname='secret',ip='secret',link_risk='LOW',security_risk=20)]));self.assertNotIn('secret',json.dumps(b));self.assertEqual(b['devices'][0]['security_risk'],20)
 def test_missing(self):self.assertIsNone(w.briefing({'timestamp':1})['channel']['utilization'])
 def test_history(self):
  with tempfile.TemporaryDirectory() as d:
   h=w.History(Path(d));t=int(time.time());i='a'*32;h.tick(dict(timestamp=t,devices=[],wifi_stations=[dict(device_id=i,link_risk='HIGH')]));r=h.get(1,i)['rows'][0];self.assertIsNone(r['security_risk']);self.assertEqual(r['link_risk'],'HIGH')
 def test_heatmap(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);t=int(time.time())//3600*3600+30;a=dict(timestamp=t-15,status='ok',stations=[],frequency_mhz=2462,survey_status='ok',channel_time_ms=1000,channel_busy_ms=100);b=dict(a,timestamp=t,channel_time_ms=16000,channel_busy_ms=7600)
   with closing(sqlite3.connect(p/'wifi-history.sqlite')) as c, c:c.execute('CREATE TABLE samples(ts INTEGER PRIMARY KEY,body TEXT)');c.executemany('INSERT INTO samples VALUES(?,?)',[(x['timestamp'],json.dumps(x)) for x in (a,b)])
   self.assertEqual(w.heatmap(p,1,t)['rows'][0]['utilization'],50)
 @patch('analyst.models',return_value=['m'])
 @patch('distributed.request',return_value={'response':'ok','done_reason':'length'})
 def test_llm(self,request,models):
  metrics={};self.assertEqual(w.narrative({'devices':[]},'ollama','m',{'max_tokens':256,'timeout':60},metrics),'ok');self.assertTrue(metrics['output_truncated'])
