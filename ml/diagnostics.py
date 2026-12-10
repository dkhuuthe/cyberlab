"""Bounded, sanitized job diagnostics and shared training preflight."""
import json,sqlite3,time
from contextlib import closing
from train import load,split

def readiness(path,db):
    try:
        rows,m=load(path,path/'labels.csv' if (path/'labels.csv').is_file() else None)
        a,b,cut=split(rows,'iforest')
    except (ValueError,OSError,KeyError,TypeError,OverflowError):
        return {'ready':False,'error':'Dataset checksum, schema or row validation failed'}
    ready=len(a)>=100 and len(b)>=20
    latest=None
    try:
        with closing(sqlite3.connect(db)) as c:
            latest=c.execute("SELECT MAX(ts) FROM events WHERE source='behavior'").fetchone()[0]
    except sqlite3.Error:pass
    end=m.get('end',max((r[0] for r in rows),default=0))
    return {'ready':ready,'error':None if ready else 'Insufficient samples after time split: need 100 train and 20 test', 'rows':len(rows),'train_rows':len(a),'test_rows':len(b),'test_start':cut,'rejected':m.get('rejected',0),'duplicates':m.get('duplicates',0),'conflicts':m.get('conflicts',0),'dataset_end':end,'latest_telemetry':latest,'newer_telemetry':latest>end if latest is not None else None}

def failure(text,rc):
    for needle,message in [('need >=100','Insufficient samples after time split'),('schema/checksum','Dataset schema or checksum mismatch'),('No valid rows','No valid telemetry rows'),('Input limit reached','Input limit reached; narrow export period'),('ModuleNotFoundError','Python dependency missing'),('PermissionError','Permission denied'),('MemoryError','Memory allocation failed'),('invalid row','Invalid dataset row')]:
        if needle in text:return message
    return 'Process killed (possible resource limit)' if rc==-9 else f'Worker failed (exit {rc}); inspect service resources'

class History:
    def __init__(self,path):
        self.path=path
        with closing(sqlite3.connect(path)) as c,c:
            c.execute('CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,started REAL,body TEXT)')
            for ident,body in c.execute('SELECT id,body FROM jobs').fetchall():
                j=json.loads(body)
                if j['state'] in ('running','cancelling'):
                    j.update(state='interrupted',error='Service restarted before completion',finished=time.time(),duration=None)
                    c.execute('UPDATE jobs SET body=? WHERE id=?',(json.dumps(j),ident))
    def save(self,j):
        with closing(sqlite3.connect(self.path)) as c,c:
            c.execute('INSERT OR REPLACE INTO jobs VALUES(?,?,?)',(j['output'],j['started'],json.dumps(j)))
            c.execute('DELETE FROM jobs WHERE id IN (SELECT id FROM jobs ORDER BY started DESC LIMIT -1 OFFSET 500)')
    def list(self):
        with closing(sqlite3.connect(self.path)) as c:
            return [json.loads(b) for b, in c.execute('SELECT body FROM jobs ORDER BY started DESC LIMIT 100')]
