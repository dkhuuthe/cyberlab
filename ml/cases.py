"""Bounded local case store. Evidence is captured server-side, never supplied by browser."""
import sqlite3,json,time,re,uuid
from contextlib import closing,contextmanager
STATES={'OPEN','INVESTIGATING','RESOLVED','CLOSED'}
class Store:
 def __init__(self,root):self.path=root/'incident-cases.sqlite'
 @contextmanager
 def db(self):
  with closing(sqlite3.connect(self.path,timeout=3)) as c,c:
   c.row_factory=sqlite3.Row
   c.execute('PRAGMA max_page_count=32768')
   c.execute('CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, created INTEGER, updated INTEGER, state TEXT, title TEXT, device_id TEXT, evidence TEXT, revision INTEGER)')
   c.execute('CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, case_id TEXT, timestamp INTEGER, body TEXT)');yield c
 def create(self,report,title):
  if not isinstance(title,str) or not 1<=len(title.strip())<=160 or len(report['cases'])!=1:raise ValueError('Select one current incident and title')
  raw=json.dumps(report,ensure_ascii=True,allow_nan=False);d=report['cases'][0]['device_id'];now=int(time.time());i=uuid.uuid4().hex
  if len(raw)>262144:raise ValueError('Evidence too large')
  with self.db() as c:
   c.execute('BEGIN IMMEDIATE')
   if c.execute('SELECT count(*) FROM cases').fetchone()[0]>=500:raise ValueError('Case limit reached')
   c.execute('INSERT INTO cases VALUES(?,?,?,?,?,?,?,?)',(i,now,now,'OPEN',title.strip(),d,raw,1))
  return self.get(i)
 def get(self,i=''):
  with self.db() as c:
   if not i:return {'cases':[dict(r) for r in c.execute('SELECT id,created,updated,state,title,device_id,revision FROM cases ORDER BY updated DESC,id LIMIT 500')]}
   if not re.fullmatch('[0-9a-f]{32}',i):raise ValueError('Invalid case ID')
   r=c.execute('SELECT * FROM cases WHERE id=?',(i,)).fetchone()
   if r is None:raise ValueError('Unknown case')
   v=dict(r);v['evidence']=json.loads(v['evidence']);v['notes']=[dict(n) for n in c.execute('SELECT timestamp,body FROM notes WHERE case_id=? ORDER BY id',(i,))];return v
 def update(self,v):
  i=v.get('id');rev=v.get('revision');state=v.get('state');note=v.get('note','')
  if not isinstance(i,str) or not re.fullmatch('[0-9a-f]{32}',i) or type(rev) is not int or state not in STATES or not isinstance(note,str) or len(note)>2000:raise ValueError('Invalid update')
  now=int(time.time())
  with self.db() as c:
   c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT revision,state FROM cases WHERE id=?',(i,)).fetchone()
   if r is None:raise ValueError('Unknown case')
   if r['revision']!=rev:raise Conflict()
   if state!=r['state'] or note.strip():
    if c.execute('SELECT count(*) FROM notes WHERE case_id=?',(i,)).fetchone()[0]>=100:raise ValueError('Case history limit')
    c.execute('INSERT INTO notes(case_id,timestamp,body) VALUES(?,?,?)',(i,now,('State: '+r['state']+' -> '+state+'\n' if state!=r['state'] else '')+note.strip()))
    c.execute('UPDATE cases SET state=?,updated=?,revision=revision+1 WHERE id=?',(state,now,i))
  return self.get(i)
class Conflict(Exception):pass
