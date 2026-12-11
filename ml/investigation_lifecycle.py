"""Durable security/DPI jobs and explicit manual case associations."""
import json, sqlite3, time, secrets, re
from contextlib import closing, contextmanager
import unified_investigations as catalog
import cases
@contextmanager
def db(root):
    with closing(sqlite3.connect(root/'unified-ai.sqlite',timeout=3)) as c,c:
        c.execute('PRAGMA max_page_count=16384')
        c.execute('CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, created INTEGER, state TEXT, body TEXT, kind TEXT)')
        c.execute('CREATE TABLE IF NOT EXISTS case_links(kind TEXT, report_id TEXT, case_id TEXT, ts INTEGER, note TEXT, PRIMARY KEY(kind,report_id,case_id))')
        yield c

def encode(v):
    raw=json.dumps(v,allow_nan=False)
    if len(raw.encode())>262144:raise ValueError('report too large')
    return raw

def start(root,kind,record):
    if kind not in ('security','dpi','graph'):raise ValueError('kind')
    ident=secrets.token_hex(16); now=int(time.time()); raw=encode(dict(record,state='running'))
    with db(root) as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute("DELETE FROM reports WHERE state!='running' AND created<? AND NOT EXISTS(SELECT 1 FROM case_links l WHERE l.kind=reports.kind AND l.report_id=reports.id)",(now-30*86400,))
        # Reclaim only old, terminal, unlinked reports; reserve room for completion.
        for _ in range(16):
            pages,free,cap=[c.execute('PRAGMA '+k).fetchone()[0] for k in ('page_count','freelist_count','max_page_count')]
            count=c.execute('SELECT count(*) FROM reports').fetchone()[0]
            if count<500 and pages-free<cap*0.85:break
            removed=c.execute("DELETE FROM reports WHERE id IN (SELECT id FROM reports WHERE state IN ('done','partial','failed','interrupted') AND NOT EXISTS(SELECT 1 FROM case_links l WHERE l.kind=reports.kind AND l.report_id=reports.id) ORDER BY created,id LIMIT 10)").rowcount
            if not removed:raise ValueError('protected storage limit; export and review storage')
        else:raise ValueError('storage pressure; review storage')
        c.execute('INSERT INTO reports VALUES(?,?,?,?,?)',(ident,now,'running',raw,kind))
    return ident

def finish(root,ident,result):
    with db(root) as c:
        c.execute('BEGIN IMMEDIATE'); row=c.execute("SELECT body FROM reports WHERE id=? AND state='running'",(ident,)).fetchone()
        if not row:raise ValueError('job not running')
        v=json.loads(row[0]);v.update(result);v['finished']=int(time.time());state=v['state']
        if state not in ('done','partial','failed'):raise ValueError('state')
        if state=='done' and v.get('metrics',{}).get('output_truncated'):state='partial'
        v['state']=state;c.execute('UPDATE reports SET state=?,body=? WHERE id=?',(state,encode(v),ident))

def recover(root):
    with db(root) as c:
        c.execute('BEGIN IMMEDIATE')
        for ident,raw in c.execute("SELECT id,body FROM reports WHERE state='running'").fetchall():
            v=json.loads(raw);v.update(state='interrupted',finished=int(time.time()));c.execute("UPDATE reports SET state='interrupted',body=? WHERE id=?",(encode(v),ident))

def link(root,v):
    kind=v.get('kind'); ident=v.get('id'); case=v.get('case_id'); note=v.get('note','')
    if kind not in catalog.SOURCES or not all(isinstance(x,str) and re.fullmatch('[0-9a-f]{32}',x) for x in (ident,case)) or not isinstance(note,str) or not 1<=len(note.strip())<=1000:raise ValueError('invalid association')
    cases.Store(root).get(case)
    report=catalog.query(root,kind,ident)
    if not report or report['state']=='running':raise ValueError('report unavailable or running')
    with db(root) as c:
        c.execute('BEGIN IMMEDIATE')
        if c.execute('SELECT count(*) FROM case_links').fetchone()[0]>=5000:raise ValueError('link limit')
        c.execute('INSERT OR IGNORE INTO case_links VALUES(?,?,?,?,?)',(kind,ident,case,int(time.time()),note.strip()))
    return {'ok':True,'association':'manual, not causal'}

def timeline(root,case):
    if not isinstance(case,str) or not re.fullmatch('[0-9a-f]{32}',case):raise ValueError('invalid case')
    info=cases.Store(root).get(case)
    with db(root) as c: links=c.execute('SELECT kind,report_id,ts,note FROM case_links WHERE case_id=? ORDER BY ts DESC LIMIT 100',(case,)).fetchall()
    rows=[dict(timestamp=info['created'],type='case_created')]+[dict(timestamp=n['timestamp'],type='case_note',note=n['body']) for n in info['notes']]
    for kind,ident,ts,note in links:
        r=catalog.query(root,kind,ident)
        rows.append(dict(timestamp=ts,type='manual_link',kind=kind,id=ident,note=note,report_state=r['state'] if r else 'unavailable',report_timestamp=r['timestamp'] if r else None))
    return {'case_id':case,'rows':sorted(rows,key=lambda r:r['timestamp']),'link_limit':100,'association':'manual, not causal'}
