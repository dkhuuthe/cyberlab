from contextlib import closing
import sqlite3,json,time,re

def db(root):
    c=sqlite3.connect(root/'file-investigations.sqlite',timeout=5)
    c.execute('CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, ts INTEGER, body TEXT, case_id TEXT)')
    return c

def save(root,record):
    with closing(db(root)) as c, c:
        c.execute('INSERT INTO reports VALUES(?,?,?,NULL)',(record['job_id'],int(time.time()),json.dumps(record)))
        c.execute('DELETE FROM reports WHERE id IN (SELECT id FROM reports ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET 500)')

def history(root,page=0):
    if not 0<=page<=49:raise ValueError('invalid page')
    with closing(db(root)) as c, c:
        return {'rows':[dict(json.loads(b),case_id=k) for b,k in c.execute('SELECT body,case_id FROM reports ORDER BY ts DESC,rowid DESC LIMIT 10 OFFSET ?',(page*10,))], 'total':c.execute('SELECT count(*) FROM reports').fetchone()[0]}

def link(root,ident,case_id):
    import cases
    if not all(isinstance(x,str) and re.fullmatch('[0-9a-f]{32}',x) for x in (ident,case_id)):raise ValueError('invalid ID')
    cases.Store(root).get(case_id)
    with closing(db(root)) as c, c:
        if c.execute('UPDATE reports SET case_id=? WHERE id=?',(case_id,ident)).rowcount!=1:raise ValueError('unknown report')
    return {'ok':True,'note':'Manual association, not device attribution'}
