"""Persistent human-attested case checklist; never executes response actions."""
import json, sqlite3, time
from contextlib import closing, contextmanager
import cases
PLAYBOOKS={
 'general':['Xác minh thiết bị và Risk','Lưu evidence và kiểm tra nguồn','Phân tích graph và giả thuyết','Review rule hoặc ghi lý do không đổi','Review response và tác động','Xác minh kết quả và ghi case notes'],
 'dns':['Xác minh DNS event và thiết bị','Đối chiếu domain và baseline','Kiểm tra DNS rule trên mẫu','Review native validation và revision','Xác minh DNS alerts sau xử lý'],
 'wifi':['Xác minh RSSI và channel utilization','Đối chiếu baseline và retry counters','Phân biệt link health và security risk','Review biện pháp vận hành','Xác minh link health sau xử lý'],
 'file':['Xác minh nguồn capture và độ đầy đủ','Kiểm tra SHA-256 và reputation','Review DPI evidence và AI hypothesis','Review response thủ công','Xác minh và lưu evidence']}
class Conflict(Exception):pass
class Store:
 def __init__(self,root):self.root=root
 @contextmanager
 def db(self):
  with closing(sqlite3.connect(self.root/'case-workflows.sqlite',timeout=3)) as c,c:
   c.execute('PRAGMA max_page_count=8192')
   c.execute('CREATE TABLE IF NOT EXISTS workflows(case_id TEXT PRIMARY KEY, body TEXT NOT NULL)')
   yield c
 def get(self,i):
  if not isinstance(i,str) or not i:raise ValueError("Select case")
  case=cases.Store(self.root).get(i)
  if not i:raise ValueError('Select case')
  with self.db() as c:r=c.execute('SELECT body FROM workflows WHERE case_id=?',(i,)).fetchone()
  return {'case_id':i,'case_revision':case['revision'],'workflow':json.loads(r[0]) if r else None,'playbooks':PLAYBOOKS}
 def change(self,v):
  i=v.get('case_id')
  if not isinstance(i,str) or not i:raise ValueError('Select case')
  case=cases.Store(self.root).get(i)
  if not i or case['state']=='CLOSED':raise ValueError('Select open case')
  if type(v.get('revision')) is not int:raise ValueError('Revision required')
  with self.db() as c:
   c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT body FROM workflows WHERE case_id=?',(i,)).fetchone();w=json.loads(r[0]) if r else None
   if v['revision']!=(w['revision'] if w else 0):raise Conflict('Workflow changed; reload')
   if not w:
    p=v.get('playbook')
    if v.get('action')!='start' or not isinstance(p,str) or p not in PLAYBOOKS:raise ValueError('Select playbook')
    w={'playbook':p,'revision':1,'steps':[{'state':'pending','note':'','reference':''} for _ in PLAYBOOKS[p]],'history':[]}
   else:
    k=v.get('step');state=v.get('state');note=v.get('note');ref=v.get('reference','')
    if v.get('action')!='update' or type(k) is not int or not 0<=k<len(w['steps']) or state not in ('pending','done','skipped') or not isinstance(note,str) or not 1<=len(note.strip())<=500 or not isinstance(ref,str) or len(ref)>160:raise ValueError('Invalid step or note')
    if len(w['history'])>=100:raise ValueError('Workflow audit limit')
    w['steps'][k]={'state':state,'note':note.strip(),'reference':ref};w['revision']+=1
    w['history'].append(dict(step=k,state=state,note=note.strip(),reference=ref,timestamp=int(time.time()),case_revision=case['revision']))
   c.execute('INSERT OR REPLACE INTO workflows VALUES(?,?)',(i,json.dumps(w,ensure_ascii=True)))
  return self.get(i)
