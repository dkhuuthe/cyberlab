"""Local correlation; IP-only evidence is never guessed onto a MAC."""
import sqlite3,time,json,re,hmac,hashlib,math
from contextlib import closing,contextmanager
from pathlib import Path
MAC=re.compile(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}')
DNS={'DNS_NXDOMAIN_BURST','DNS_DGA_HEURISTIC','DNS_TUNNEL_HEURISTIC','DNS_QUERY_BURST'}
TLS={'POSSIBLE_DOT','POSSIBLE_DOH','POSSIBLE_DOQ','POSSIBLE_DOH3','TLS_CLIENT_HELLO','QUIC_LONG_HEADER'}
class Risk:
 def __init__(self,root,db,key):self.path=root/'ml-history.sqlite';self.db=db;self.key=key
 @contextmanager
 def connect(self):
  with closing(sqlite3.connect(self.path,timeout=3)) as c, c:
   c.execute('CREATE TABLE IF NOT EXISTS scores (model TEXT, timestamp INTEGER, device_id TEXT, score REAL, flagged INTEGER, PRIMARY KEY(model,timestamp,device_id))');yield c
 def save(self,rows):
  with self.connect() as c:
   c.executemany('INSERT OR IGNORE INTO scores VALUES(?,?,?,?,?)',[(r['model'],r['timestamp'],r['device_id'],r['score'],int(r['flagged'])) for r in rows]);c.execute('DELETE FROM scores WHERE timestamp<?',(int(time.time())-7*86400,));c.execute('DELETE FROM scores WHERE rowid IN (SELECT rowid FROM scores ORDER BY timestamp DESC,rowid DESC LIMIT -1 OFFSET 100000)')
 def history(self,now,hours=24):
  with self.connect() as c:return [dict(zip(('model','timestamp','device_id','score','flagged'),r)) for r in c.execute('SELECT model,timestamp,device_id,score,flagged FROM scores WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp DESC LIMIT 1000',(now-hours*3600,now))]
 def snapshot(self,now=None):
  now=int(time.time()) if now is None else now;key=self.key.read_bytes();assert len(key)==32
  devices={};unassigned=[];timeline=[]
  def add(id,ts,kind,category,weight):
   d=devices.setdefault(id,{'device_id':id,'components':{},'events':0,'last_seen':0});d['components'][category]=max(weight,d['components'].get(category,0));d['events']+=1;d['last_seen']=max(ts,d['last_seen']);timeline.append({'device_id':id,'timestamp':ts,'type':kind,'category':category,'weight':weight})
  def pseud(mac):return hmac.new(key,mac.lower().encode(),hashlib.sha256).hexdigest()[:32]
  with closing(sqlite3.connect(Path(self.db).resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
   records=c.execute("SELECT source,ts,body FROM events WHERE source IN ('alerts','behavior','tls') AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 10001",(now-900,now)).fetchall()
  truncated=len(records)>10000
  for source,ts,body in records[:10000]:
   try:v=json.loads(body)
   except (ValueError,TypeError):continue
   if not isinstance(v,dict) or v.get('timestamp')!=ts:continue
   mac=v.get('mac') if source!='alerts' else v.get('source_mac',v.get('mac'));kind=v.get('type','');category=None;weight=0
   if source=='behavior':
    n=v.get('risk_score');
    if type(n) not in (int,float) or not math.isfinite(n) or not 0<=n<=100:continue
    kind='BEHAVIOR_WINDOW';category='behavior';weight=round(n*.30)
   elif source=='tls' and kind in TLS:category='tls_context'
   elif source=='alerts' and kind in DNS:category='dns';weight=20
   elif source=='alerts' and kind=='BEHAVIOR_ANOMALY':continue # same evidence as window
   elif source=='alerts' and kind=='SIGNATURE_MATCH':category='signature';weight={'LOW':10,'MEDIUM':25,'HIGH':40}.get(v.get('severity'),0)
   else:continue
   if isinstance(mac,str) and MAC.fullmatch(mac):add(pseud(mac),ts,kind,category,weight)
   elif category=='signature':unassigned.append({'timestamp':ts,'type':kind,'weight':weight,'rule_id':v.get('rule_id') if type(v.get('rule_id'))==int else None})
  with self.connect() as c:
   ml=c.execute('SELECT model,timestamp,device_id,score,flagged FROM scores WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp DESC LIMIT 10001',(now-900,now)).fetchall()
  truncated|=len(ml)>10000
  for model,ts,id,score,flagged in ml[:10000]:add(id,ts,'ML_ANOMALY' if flagged else 'ML_NORMAL','ml',30 if flagged else 0)
  for d in devices.values():
   # DNS and behavior may describe the same traffic: take maximum, not sum.
   x=d['components'];d['risk']=min(100,x.get('signature',0)+max(x.get('behavior',0),x.get('dns',0))+x.get('ml',0));d['level']='HIGH' if d['risk']>=60 else 'MEDIUM' if d['risk']>=30 else 'LOW'
  return {'timestamp':now,'window_seconds':900,'truncated':truncated,'devices':sorted(devices.values(),key=lambda d:(-d['risk'],d['device_id']))[:256],'timeline':sorted(timeline,key=lambda r:r['timestamp'],reverse=True)[:300],'unassigned_signatures':unassigned[:100],'unassigned_count':len(unassigned)}
