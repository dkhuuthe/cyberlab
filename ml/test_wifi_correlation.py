from contextlib import closing
import unittest,tempfile,sqlite3
from pathlib import Path
from wifi_correlation import correlate
class Correlation(unittest.TestCase):
 def test_context(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); i='a'*32; b={'timestamp':1000,'devices':[{'device_id':i,'signal_dbm':-60}],'channel':{'frequency_mhz':2462,'utilization':40}}
   self.assertEqual(correlate(b,p)['status'],'unavailable')
   with closing(sqlite3.connect(p/'wifi-baseline.sqlite')) as c, c:
    c.executescript('CREATE TABLE baseline(device,metric,n,mean,var,ts); CREATE TABLE events(device,ts,kind);')
    c.execute('INSERT INTO baseline VALUES(?,?,?,?,?,?)',(i,'signal_dbm',30,-40,1,990));c.execute('INSERT INTO baseline VALUES(?,?,?,?,?,?)',('ap:2462','utilization',2,10,1,990));c.execute('INSERT INTO events VALUES(?,?,?)',(i,995,'RETRY_BURST'))
   x=correlate(b,p);self.assertEqual(x['devices'][i]['signal_dbm']['state'],'degraded');self.assertEqual(x['channel']['utilization']['state'],'learning');self.assertEqual(len(x['events']),1)
