"""Persistent bounded operational events and EWMA, no security score changes."""
import json,time,sqlite3,math,hmac,hashlib
from contextlib import closing
import wifi_soc
class Store:
 def __init__(self,root):self.path=root/'wifi-baseline.sqlite';self.root=root
 def connect(self):
  c=sqlite3.connect(self.path,timeout=2);c.execute('PRAGMA max_page_count=16384');c.executescript('CREATE TABLE IF NOT EXISTS baseline(device TEXT,metric TEXT,n INTEGER,mean REAL,var REAL,ts INTEGER,PRIMARY KEY(device,metric)); CREATE TABLE IF NOT EXISTS events(ts INTEGER,device TEXT,kind TEXT,PRIMARY KEY(ts,device,kind)); CREATE TABLE IF NOT EXISTS cursor(ts INTEGER PRIMARY KEY);');return c
 def tick(self,key):
  with closing(sqlite3.connect((self.root/'wifi-history.sqlite').resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as r:
   raw=r.execute('SELECT body FROM samples ORDER BY ts DESC LIMIT 2').fetchall()
  if len(raw)!=2:return
  a,b=[json.loads(x[0]) for x in reversed(raw)];t=b['timestamp'];now=int(time.time())
  if not 0<=now-t<=60 or not 0<t-a['timestamp']<=60:return
  with closing(self.connect()) as c,c:
   last=c.execute('SELECT MAX(ts) FROM cursor').fetchone()[0]
   if last is not None and t<=last:return
   def event(i,k):c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?)',(t,i,k))
   def ident(m):return hmac.new(key,m.encode(),hashlib.sha256).hexdigest()[:32] if m else 'ap'
   def learn(i,k,v,floor,direction):
    if type(v) not in (int,float) or not math.isfinite(v):return
    old=c.execute('SELECT n,mean,var,ts FROM baseline WHERE device=? AND metric=?',(i,k)).fetchone()
    if not old or t-old[3]>86400:n,mean,var=1,v,0
    else:
     n,mean,var,_=old;delta=v-mean
     if n>=30 and direction*delta>max(floor,4*math.sqrt(max(0,var))):event(i,'BASELINE_'+k.upper());return
     n=min(n+1,1000000);mean+=.05*delta;var=.95*(var+.05*delta*delta)
    c.execute('INSERT OR REPLACE INTO baseline VALUES(?,?,?,?,?,?)',(i,k,n,mean,var,t))
   rows,events=wifi_soc.derive([a,b]);
   for e in events:event(ident(e['mac']),e['type'])
   learn('ap:'+str(b.get('frequency_mhz')),'utilization',rows[-1]['channel_utilization'],20,1)
   if a['status']==b['status']=='ok':
    for s in b['stations']:
     i=ident(s['mac']);r,ev=wifi_soc.derive([a,b],s['mac'])
     for e in ev:event(ident(e['mac']),e['type'])
     for k,f,d in [('signal_dbm',10,-1),('retry_per_sec',10,1),('failed_per_sec',.5,1)]:learn(i,k,r[-1][k],f,d)
   c.execute('DELETE FROM baseline WHERE ts<?',(t-86400,));c.execute('DELETE FROM baseline WHERE rowid IN (SELECT rowid FROM baseline ORDER BY ts DESC LIMIT -1 OFFSET 1024)');c.execute('DELETE FROM events WHERE ts<?',(t-604800,));c.execute('DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY ts DESC LIMIT -1 OFFSET 20000)');c.execute('DELETE FROM cursor');c.execute('INSERT INTO cursor VALUES(?)',(t,))
 def get(self):
  with closing(self.connect()) as c:
   return {'baseline':[dict(device_id=i,metric=k,samples=n,mean=m,variance=v,timestamp=t,ready=n>=30) for i,k,n,m,v,t in c.execute('SELECT * FROM baseline ORDER BY ts DESC LIMIT 1024')],'events':[dict(timestamp=t,device_id=i,type=k) for t,i,k in c.execute('SELECT * FROM events ORDER BY ts DESC LIMIT 500')]}
 def run(self,key):
  while True:
   try:self.tick(key.read_bytes())
   except Exception as e:print('wifi baseline:',type(e).__name__,flush=True)
   time.sleep(15)
