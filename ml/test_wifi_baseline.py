from contextlib import closing
import unittest,tempfile,time,sqlite3,json
from pathlib import Path
from unittest.mock import patch
import wifi_baseline as w,wifi_analysis as a
class Baseline(unittest.TestCase):
 def test_persistent_dedup(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);t=int(time.time());s=w.Store(p)
   with closing(sqlite3.connect(p/'wifi-history.sqlite')) as c, c:
    c.execute('CREATE TABLE samples(ts INTEGER PRIMARY KEY,body TEXT)')
    for i in range(32):
     ts=t-15*(31-i);v=dict(timestamp=ts,status='ok',stations=[],frequency_mhz=2462,survey_status='ok',channel_time_ms=15000*(i+1),channel_busy_ms=1500*(i+1)+(9000 if i==31 else 0));c.execute('INSERT INTO samples VALUES(?,?)',(ts,json.dumps(v)));c.commit()
     with patch('wifi_baseline.time.time',return_value=ts):s.tick(b'x'*32);s.tick(b'x'*32)
   r=w.Store(p).get();self.assertEqual(r['baseline'][0]['samples'],30);self.assertEqual(r['events'][0]['type'],'BASELINE_UTILIZATION')
 @patch('analyst.models',return_value=['m'])
 @patch('distributed.request',return_value={'response':'complete END_REPORT','done_reason':'stop','eval_count':12})
 def test_complete(self,req,models):
  m={};self.assertEqual(a.narrative({},'ollama','m',{'mode':'deep','timeout':60},m),'complete');self.assertTrue(m['report_complete']);self.assertEqual(m['max_tokens'],2048)
 @patch('analyst.models',return_value=['m'])
 @patch('distributed.request',return_value={'response':'unfinished','done_reason':'stop'})
 def test_missing_marker(self,req,models):
  m={};a.narrative({},'ollama','m',{'timeout':60},m);self.assertFalse(m['report_complete'])
 def test_summary(self):
  b=a.briefing(dict(timestamp=1,wifi_stations=[dict(device_id='a'*32,signal_dbm=-40,link_risk='LOW',security_risk=0)]));s=a.verified_summary(b);self.assertIn('-40 dBm (tốt)',s);self.assertIn('không chứng minh an toàn',s)
