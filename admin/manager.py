#!/usr/bin/env python3
"""Loopback rule administration; separate unprivileged process."""
import argparse, hashlib, hmac, json, os, pathlib, sqlite3, subprocess, tempfile, time
from http.server import HTTPServer, BaseHTTPRequestHandler
LIMIT=262144

def digest(b): return hashlib.sha256(b).hexdigest()
def atomic(path, data):
    fd,name=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data); f.flush(); os.fchmod(f.fileno(),0o644); os.fsync(f.fileno())
        os.replace(name,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.exists(name): os.unlink(name)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--state',type=pathlib.Path,required=True); p.add_argument('--tokens',type=pathlib.Path,required=True); p.add_argument('--validator',default='/usr/local/bin/rust-ids'); p.add_argument('--port',type=int,default=18081); a=p.parse_args()
    tokens=json.loads(a.tokens.read_text()); assert set(tokens)=={'viewer','admin'} and all(isinstance(t,str) and len(t)>=32 for t in tokens.values()) and tokens['viewer']!=tokens['admin']
    rules=a.state/'rules.json'; db=sqlite3.connect(a.state/'audit.sqlite'); db.execute('CREATE TABLE IF NOT EXISTS revisions(id INTEGER PRIMARY KEY, ts INTEGER, actor TEXT, action TEXT, old BLOB, new BLOB, status TEXT)'); db.commit()
    def read():
        with rules.open('rb') as f: b=f.read(LIMIT+1)
        if len(b)>LIMIT: raise ValueError('rules too large')
        return b
    class Handler(BaseHTTPRequestHandler):
        def setup(self): super().setup(); self.connection.settimeout(10)
        def log_message(self,*args): pass
        def reply(self,status,data,html=False):
            b=data.encode() if html else json.dumps(data).encode(); self.send_response(status); self.send_header('Content-Type','text/html; charset=utf-8' if html else 'application/json'); self.send_header('Content-Length',str(len(b))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"); self.end_headers(); self.wfile.write(b)
        def guard(self,write=False):
            host=self.headers.get('Host'); origin=self.headers.get('Origin'); allowed=host in (f'127.0.0.1:{a.port}',f'localhost:{a.port}')
            if not allowed or (origin is not None and origin!='http://'+host) or (write and origin!='http://'+host): self.reply(403,{'error':'origin/host'}); return None
            token=self.headers.get('Authorization',''); role=next((r for r,t in tokens.items() if hmac.compare_digest(token.encode(),('Bearer '+t).encode())),None)
            if not role: self.reply(401,{'error':'authentication required'}); return None
            if write and role!='admin': self.reply(403,{'error':'admin required'}); return None
            return role
        def do_GET(self):
            if self.path=='/':
                if self.headers.get('Host') not in (f'127.0.0.1:{a.port}',f'localhost:{a.port}'): return self.reply(403,{})
                return self.reply(200,pathlib.Path(__file__).with_name('index.html').read_text(),True)
            if not self.guard(): return
            if self.path=='/rules':
                b=read(); return self.reply(200,{'rules':json.loads(b),'etag':digest(b)})
            if self.path=='/audit': return self.reply(200,{'revisions':[dict(zip(('id','timestamp','actor','action','status'),r)) for r in db.execute('SELECT id,ts,actor,action,status FROM revisions ORDER BY id DESC LIMIT 100')]})
            self.reply(404,{})
        def do_POST(self):
            role=self.guard(True)
            if not role:return
            try:
                if self.headers.get('Transfer-Encoding') or self.headers.get_content_type()!='application/json': return self.reply(400,{'error':'JSON required'})
                n=int(self.headers.get('Content-Length','0')); assert 0<n<=LIMIT
                v=json.loads(self.rfile.read(n)); old=read()
                if v.get('etag')!=digest(old): return self.reply(409,{'error':'reload current rules'})
                if self.path in ('/apply','/validate'): new=json.dumps(v['rules'],indent=2,ensure_ascii=True).encode()+b'\n'
                elif self.path=='/rollback':
                    row=db.execute("SELECT old FROM revisions WHERE id=? AND status='applied'",(int(v['id']),)).fetchone()
                    if not row:return self.reply(404,{'error':'revision missing'})
                    new=row[0]
                else:return self.reply(404,{})
                if len(new)>LIMIT:raise ValueError('rules too large')
                with tempfile.NamedTemporaryFile(dir=a.state) as f:
                    f.write(new); f.flush(); result=subprocess.run([a.validator,'--validate-rules',f.name],capture_output=True,timeout=10)
                if result.returncode:return self.reply(422,{'error':'IDS rejected rules','detail':result.stderr.decode(errors='replace')[:1000]})
                if self.path=='/validate':return self.reply(200,{'valid':True})
                if db.execute("SELECT count(*) FROM revisions").fetchone()[0]>=1000:return self.reply(507,{'error':'audit capacity reached'})
                cur=db.execute('INSERT INTO revisions(ts,actor,action,old,new,status) VALUES(?,?,?,?,?,?)',(int(time.time()),role,self.path,old,new,'pending')); db.commit(); rid=cur.lastrowid
                atomic(rules,new); db.execute("UPDATE revisions SET status='applied' WHERE id=?",(rid,)); db.commit(); self.reply(200,{'revision':rid,'etag':digest(new),'status':'published; verify IDS reload'})
            except (ValueError,KeyError,TypeError,AssertionError): self.reply(400,{'error':'invalid request'})
            except Exception: self.reply(500,{'error':'operation failed; inspect audit and rules'})
    HTTPServer(('127.0.0.1',a.port),Handler).serve_forever()
if __name__=='__main__':main()
