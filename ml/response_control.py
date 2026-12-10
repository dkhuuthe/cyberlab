"""Controlled local review tasks only. No network or shell execution."""
import json, sqlite3, time
from contextlib import closing, contextmanager
import response_ai
class Conflict(Exception): pass
CHECKS={
 'review_dns':['Review DNS logs and expected applications','Compare query anomalies with normal activity'],
 'review_model':['Check training readiness and model metrics','Review feature window and false positives'],
 'review_baseline':['Compare historical baseline and current feature window','Check legitimate workloads and IDS evidence'],
 'review_signature':['Review original signature and matching evidence','Check rule scope and false positives'],
 'review_evidence':['Review saved evidence and missing context']}
class Store:
 def __init__(self,root):self.root=root
 @contextmanager
 def db(self):
  with closing(sqlite3.connect(self.root/'response-control.sqlite',timeout=3)) as c,c:
   c.row_factory=sqlite3.Row
   c.execute('PRAGMA max_page_count=8192')
   c.execute('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, body TEXT NOT NULL, state TEXT NOT NULL, revision INTEGER NOT NULL, updated INTEGER NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, job TEXT, state TEXT, note TEXT, timestamp INTEGER)')
   yield c
 def save(self,result):
  if result.get('state') not in ('done','failed'):raise ValueError('Job not finished')
  if result['state']=='done':response_ai.validate({k:result['plan'][k] for k in ('action','reason','impact')})
  with self.db() as c:
   c.execute('BEGIN IMMEDIATE')
   if c.execute('SELECT count(*) FROM jobs').fetchone()[0]>=500:raise ValueError('History limit reached')
   c.execute('INSERT INTO jobs VALUES(?,?,?,?,?)',(result['job_id'],json.dumps(result), 'ADVISORY' if result['state']=='done' else 'FAILED',1,int(time.time())))
 def get(self):
  with self.db() as c:return {'jobs':[dict(r,body=json.loads(r['body'])) for r in c.execute('SELECT * FROM jobs ORDER BY updated DESC,id LIMIT 100')],'audit':[dict(r) for r in c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 100')]}
 def change(self,v):
  with self.db() as c:
   c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT * FROM jobs WHERE id=?',(v.get('id'),)).fetchone()
   if not r or type(v.get('revision')) is not int or r['revision']!=v['revision']:raise Conflict('Refresh job revision')
   b=json.loads(r['body']);a=v.get('action');note=v.get('note','')
   if b['state']!='done':raise ValueError('No valid advisory')
   plan=response_ai.validate({k:b['plan'][k] for k in ('action','reason','impact')})
   if a!='rollback':
    rev,_=response_ai.evidence(self.root,b['case_id'])
    if rev!=b['case_revision']:raise Conflict('Case changed')
   if a=='dry_run':return {'checks':CHECKS[plan['action']],'effect':'Local review task state only','network_changes':False,'state':r['state'],'revision':r['revision']}
   transitions={('ADVISORY','propose'):'PENDING',('PENDING','approve'):'APPROVED',('PENDING','reject'):'REJECTED',('APPROVED','execute'):'EXECUTED',('EXECUTED','verify'):'VERIFIED',('EXECUTED','rollback'):'ROLLED_BACK',('VERIFIED','rollback'):'ROLLED_BACK'}
   state=transitions.get((r['state'],a))
   if not state or not isinstance(note,str) or not 1<=len(note.strip())<=1000:raise ValueError('Invalid transition or required note')
   if c.execute('SELECT count(*) FROM audit').fetchone()[0]>=5000:raise ValueError('Audit limit reached')
   c.execute('UPDATE jobs SET state=?,revision=revision+1,updated=? WHERE id=?',(state,int(time.time()),r['id']))
   c.execute('INSERT INTO audit(job,state,note,timestamp) VALUES(?,?,?,?)',(r['id'],state,note.strip(),int(time.time())))
   return {'state':state,'revision':r['revision']+1,'checks':CHECKS[plan['action']],'network_changes':False}
