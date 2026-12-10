"""Manual response review; no network execution."""
import sqlite3, time, uuid, json
from contextlib import closing, contextmanager
import cases
PLAYBOOKS={'signature':'Review original rule and source alert','dns':'Review DNS logs and expected applications','behavior':'Compare baseline and legitimate workloads','ml':'Review model quality and feature window'}
class Conflict(Exception): pass
class Store:
 def __init__(self,root): self.root=root
 @contextmanager
 def db(self):
  with closing(sqlite3.connect(self.root/'incident-response.sqlite',timeout=3)) as c,c:
   c.row_factory=sqlite3.Row
   c.execute('PRAGMA max_page_count=8192')
   c.execute('CREATE TABLE IF NOT EXISTS proposals(id TEXT PRIMARY KEY, case_id TEXT, case_revision INTEGER, state TEXT, revision INTEGER, created INTEGER, plan TEXT)')
   c.execute('CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, proposal TEXT, timestamp INTEGER, state TEXT, note TEXT)')
   yield c
 def get(self):
  with self.db() as c:
   return {'cases':cases.Store(self.root).get()['cases'], 'proposals':[dict(r,plan=json.loads(r['plan'])) for r in c.execute('SELECT * FROM proposals ORDER BY created DESC,id LIMIT 100')], 'audit':[dict(r) for r in c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 100')]}
 def change(self,v):
  action=v.get('action'); now=int(time.time())
  with self.db() as c:
   c.execute('BEGIN IMMEDIATE')
   if action=='propose':
    case=cases.Store(self.root).get(v.get('case_id','invalid'))
    if case['state'] not in ('OPEN','INVESTIGATING'): raise ValueError('Case closed')
    existing=c.execute("SELECT id,state FROM proposals WHERE case_id=? AND case_revision=? AND state IN ('PENDING','APPROVED') ORDER BY created,id LIMIT 1",(case['id'],case['revision'])).fetchone()
    if existing:return dict(existing,reused=True)
    if c.execute('SELECT count(*) FROM proposals').fetchone()[0]>=500: raise ValueError('Proposal limit')
    signals=case['evidence']['cases'][0]['signals']; plan=[PLAYBOOKS[k] for k in PLAYBOOKS if k in signals] or ['Review saved evidence manually']
    i=uuid.uuid4().hex; state='PENDING'; note='Deterministic review only; no network changes'
    c.execute('INSERT INTO proposals VALUES(?,?,?,?,?,?,?)',(i,case['id'],case['revision'],state,1,now,json.dumps(plan)))
   else:
    i=v.get('id'); r=c.execute('SELECT * FROM proposals WHERE id=?',(i,)).fetchone()
    if not r or type(v.get('revision')) is not int or r['revision']!=v['revision']: raise Conflict()
    transitions={('PENDING','approve'):'APPROVED',('PENDING','reject'):'REJECTED',('APPROVED','verify'):'VERIFIED'}
    state=transitions.get((r['state'],action)); note=v.get('note','')
    if not state or not isinstance(note,str) or not 1<=len(note.strip())<=1000: raise ValueError('Invalid transition or note')
    if action in ('approve','verify'):
     case=cases.Store(self.root).get(r['case_id'])
     if case['revision']!=r['case_revision'] or case['state'] not in ('OPEN','INVESTIGATING'): raise Conflict()
    c.execute('UPDATE proposals SET state=?,revision=revision+1 WHERE id=?',(state,i))
   c.execute('INSERT INTO audit(proposal,timestamp,state,note) VALUES(?,?,?,?)',(i,now,state,note))
  return {'id':i,'state':state}
