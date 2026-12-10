import unittest,tempfile,json,time,sqlite3
from pathlib import Path
from bridge import Bridge
class TestBridge(unittest.TestCase):
 def test_incremental(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);key=p/'key';key.write_bytes(b'x'*32);b=Bridge(str(p/'db'),p,key);f=p/'behavior.jsonl';v=dict(timestamp=int(time.time()),mac='02:00:00:00:00:01',window_seconds=60,state='monitoring',metric_names=['packets','ip_bytes','destinations','ports','dns_packets'],metrics=[10,100,2,2,1],samples=10,risk_score=0,inbound_packets=1,inbound_bytes=20);f.write_text(json.dumps(v)+'\n');b.tick();b.tick();self.assertEqual(b.status()['valid'],1);v.pop('inbound_bytes');
   with f.open('a') as h:h.write(json.dumps(v))
   b.tick();self.assertEqual(b.status()['legacy'],0)
   with f.open('a') as h:h.write('\n')
   b.tick();self.assertEqual(b.status()['legacy'],1);self.assertEqual(b.health['alerts']['state'],'FileNotFoundError')
