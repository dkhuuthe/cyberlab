"""Bounded resource history and advisory ranking; never routes evidence."""
import sqlite3,time,json,math,os
from pathlib import Path
from contextlib import closing

def number(v):
    return v if type(v) in (int,float) and math.isfinite(v) and 0<=v<=1e15 else None

def summary(row):
    m=row.get('metrics') or {}; total=number(m.get('ram_total_kib')); avail=number(m.get('ram_available_kib')); cpu=number(m.get('cpu_percent'))
    gpu=[]
    for g in (m.get('gpu') if isinstance(m.get('gpu'),list) else [])[:16]:
        if not isinstance(g,dict):continue
        gpu.append({**{k:str(g.get(k,''))[:64] for k in ('vendor','id')},**{k:number(g.get(k)) for k in ('utilization_percent','vram_total_mib','vram_used_mib','temperature_c','power_w')}})
    return {'cpu_percent':cpu if cpu is not None and cpu<=100 else None,'ram_percent':100*(total-avail)/total if total and avail is not None and avail<=total else None,'gpu':gpu}

def recommend(rows,now=None):
    now=time.time() if now is None else now; out=[]
    for r in rows:
        if r.get('state')!='online' or not 0<=now-r.get('checked',0)<=60:continue
        m=summary(r); c=m['cpu_percent']; ram=m['ram_percent']
        if c is None or ram is None:continue
        out.append({'id':r['id'],'score':round(100-(c+ram)/2,1),'basis':'host CPU/RAM headroom only'})
    return sorted(out,key=lambda r:(-r['score'],r['id']))

class History:
    def __init__(self,path):self.path=path
    def connect(self):
        c=sqlite3.connect(self.path,timeout=2);c.execute('CREATE TABLE IF NOT EXISTS samples(node TEXT,ts INTEGER,body TEXT,PRIMARY KEY(node,ts))');return c
    def record(self,rows):
        now=int(time.time())
        with closing(self.connect()) as c, c:
            for r in rows:
                if r.get('state')=='online':c.execute('INSERT OR IGNORE INTO samples VALUES(?,?,?)',(r['id'],now,json.dumps(summary(r),allow_nan=False)))
            c.execute('DELETE FROM samples WHERE ts<?',(now-7*86400,));c.execute('DELETE FROM samples WHERE rowid IN (SELECT rowid FROM samples ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET 100000)')
    def query(self,node):
        with closing(self.connect()) as c:
            return [{'timestamp':t,**json.loads(b)} for t,b in reversed(c.execute('SELECT ts,body FROM samples WHERE node=? AND ts>=? ORDER BY ts DESC LIMIT 1000',(node,int(time.time())-86400)).fetchall())]
history=History(Path(os.environ.get('ML_STATE','/var/lib/cyberlab-ml'))/'node-history.sqlite')
