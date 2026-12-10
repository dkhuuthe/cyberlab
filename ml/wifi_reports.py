"""Bounded durable wireless investigations; no execution capabilities."""
import json, sqlite3, time, secrets, re
from contextlib import closing

class Store:
    def __init__(self, root): self.path=root/'wifi-reports.sqlite'
    def connect(self):
        c=sqlite3.connect(self.path,timeout=3)
        c.execute('PRAGMA max_page_count=16384')
        c.execute('CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, created INTEGER NOT NULL, state TEXT NOT NULL, body TEXT NOT NULL)')
        return c
    def start(self,evidence,backend,model,server,mode):
        ident=secrets.token_hex(16); now=int(time.time())
        body=dict(id=ident,created=now,evidence=evidence,backend=backend,model=model,server=server,mode=mode)
        raw=json.dumps(body,allow_nan=False)
        if len(raw.encode())>65536: raise ValueError('evidence too large')
        with closing(self.connect()) as c,c:
            c.execute("DELETE FROM reports WHERE state!='running' AND created<?",(now-30*86400,))
            c.execute("DELETE FROM reports WHERE id IN (SELECT id FROM reports WHERE state!='running' ORDER BY created DESC,id DESC LIMIT -1 OFFSET 499)")
            c.execute('INSERT INTO reports VALUES(?,?,?,?)',(ident,now,'running',raw))
        return ident
    def finish(self,ident,result):
        if result['state'] not in ('done','partial','failed'):raise ValueError('state')
        with closing(self.connect()) as c,c:
            row=c.execute("SELECT body FROM reports WHERE id=? AND state='running'",(ident,)).fetchone()
            if not row:raise ValueError('not running')
            body=json.loads(row[0]);body.update(result,finished=int(time.time()))
            raw=json.dumps(body,allow_nan=False)
            if len(raw.encode())>262144:raise ValueError('report too large')
            c.execute('UPDATE reports SET state=?,body=? WHERE id=?',(result['state'],raw,ident))
    def recover(self):
        with closing(self.connect()) as c,c:
            c.execute("UPDATE reports SET state='interrupted' WHERE state='running'")
    def get(self,ident):
        if not re.fullmatch('[0-9a-f]{32}',ident):raise ValueError('id')
        with closing(self.connect()) as c: row=c.execute('SELECT state,body FROM reports WHERE id=?',(ident,)).fetchone()
        if not row:return None
        return dict(json.loads(row[1]),state=row[0])
    def list(self):
        with closing(self.connect()) as c: rows=c.execute('SELECT state,body FROM reports ORDER BY created DESC,id DESC LIMIT 100').fetchall()
        return {'rows':[dict({k:v for k,v in json.loads(body).items() if k in ('id','created','finished','backend','model','server','mode','metrics')},state=state) for state,body in rows]}
