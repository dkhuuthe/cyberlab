from contextlib import closing
import unittest,tempfile,sqlite3,json,hmac,hashlib
from pathlib import Path
from hunting import search
class HuntTest(unittest.TestCase):
 def test_filters(self):
  with tempfile.TemporaryDirectory() as t:
   root=Path(t);db=root/'telemetry.sqlite';key=b'x'*32;mac='aa:bb:cc:dd:ee:01';d=hmac.new(key,mac.encode(),hashlib.sha256).hexdigest()[:32]
   with closing(sqlite3.connect(db)) as c, c:
    c.execute('create table events(source,ts,body)');c.executemany('insert into events values(?,?,?)',[('tls',100,json.dumps({'mac':mac,'sni':'example.com','destination_port':443})),('alerts',100,json.dumps({'source_ip':'192.168.50.31'}))])
   labels={d:{'hostname':'Jellyfin','ip':'192.168.50.31'}}
   for field,q in [('hostname','jellyfin'),('domain','example.com'),('port','443'),('mac',mac),('device_id',d)]:self.assertEqual(search(root,db,key,labels,field,q,1,now=100)['matches'],1)
   self.assertIsNone(search(root,db,key,labels,'ip','192.168.50.31',1,now=100)['rows'][0]['device_id'])
   self.assertTrue(search(root,db,key,labels,now=100)['limited'])
   self.assertRaises(ValueError,search,root,db,key,labels,'port','99999')
