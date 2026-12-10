"""Incremental local JSONL bridge; no access to production SQLite."""
import json,sqlite3,time,os
from pathlib import Path
from contextlib import closing
from export import transform
SOURCES=('behavior','alerts','tls')
class Bridge:
 def __init__(self,db,logs,key):
  self.db=db;self.logs=Path(logs);self.key=key;self.health={};self.last=0
  with closing(sqlite3.connect(db)) as c,c:
   c.execute('CREATE TABLE IF NOT EXISTS events(source TEXT,ts INTEGER,body TEXT,PRIMARY KEY(source,ts,body))')
   c.execute('CREATE INDEX IF NOT EXISTS event_time ON events(ts)')
   c.execute('CREATE TABLE IF NOT EXISTS cursors(source TEXT PRIMARY KEY,dev INTEGER,ino INTEGER,pos INTEGER)')
 def tick(self):
  now=int(time.time())
  with closing(sqlite3.connect(self.db,timeout=5)) as c,c:
   for s in SOURCES:
    try:
     with (self.logs/(s+'.jsonl')).open('rb') as f:
      st=os.fstat(f.fileno());old=c.execute('SELECT dev,ino,pos FROM cursors WHERE source=?',(s,)).fetchone();pos=old[2] if old and old[:2]==(st.st_dev,st.st_ino) and old[2]<=st.st_size else 0
      f.seek(pos);end=pos+1024*1024;bad=0
      while f.tell()<end:
       start=f.tell();line=f.readline(65537)
       if not line:break
       if len(line)>65536:
        raise ValueError('oversized line; source stalled')
       if not line.endswith(b'\n'):f.seek(start);break
       try:
        v=json.loads(line);ts=v['timestamp']
        if type(ts)!=int or not 0<ts<=now+300:raise ValueError()
        if ts>=now-7*86400:c.execute('INSERT OR IGNORE INTO events VALUES(?,?,?)',(s,ts,json.dumps(v,sort_keys=True,allow_nan=False)))
       except (ValueError,TypeError,KeyError):bad+=1
      pos=f.tell();c.execute('INSERT OR REPLACE INTO cursors VALUES(?,?,?,?)',(s,st.st_dev,st.st_ino,pos));self.health[s]={'state':'ok','backlog_bytes':max(0,st.st_size-pos),'invalid_batch':bad}
    except (OSError,ValueError) as e:self.health[s]={'state':type(e).__name__}
   c.execute('DELETE FROM events WHERE ts<?',(now-7*86400,));c.execute('DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET 200000)')
  self.last=now
 def status(self):
  key=self.key.read_bytes();valid=legacy=rejected=0;now=int(time.time())
  with closing(sqlite3.connect(self.db,timeout=3)) as c:
   for body, in c.execute("SELECT body FROM events WHERE source='behavior' AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 100001",(now-7*86400,now)):
    if valid+legacy+rejected>=100000:break
    try:
     v=json.loads(body)
     if isinstance(v,dict) and ('inbound_packets' not in v or 'inbound_bytes' not in v):legacy+=1;continue
     transform(v,key);valid+=1
    except (ValueError,TypeError,KeyError,OverflowError):rejected+=1
  return {'last_sync':self.last,'sources':self.health,'valid':valid,'legacy':legacy,'rejected':rejected,'count_limit':100000,'window_days':7}
