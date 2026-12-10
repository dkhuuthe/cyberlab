"""Bounded observation history; legacy flow clocks are never interpreted as epoch."""
import hashlib,json,sqlite3,time,re
from contextlib import closing
import network,soc
SOURCES=('flows','dns_answers','tls')
LIMIT=50000

def domain(v):
    return v.lower().rstrip('.') if isinstance(v,str) and re.fullmatch(r'[A-Za-z0-9.-]{1,253}',v) else None

def normalize(source,r):
    if not isinstance(r,dict):return None
    if source=='flows':
        if not network.build({'data':{'flows':[r]}},{},b'')['edges']:return None
        keys=('a_ip','b_ip','protocol','a_port','b_port','start_ms','end_ms','a_to_b_packets','b_to_a_packets','a_to_b_ip_bytes','b_to_a_ip_bytes')
        v={k:r[k] for k in keys}
        if network.count(r.get('timestamp')) and r['timestamp']>0:v['timestamp']=r['timestamp']
        return v
    a=network.ip(r.get('client_ip')); b=network.ip(r.get('data' if source=='dns_answers' else 'destination_ip')); d=domain(r.get('domain' if source=='dns_answers' else 'sni')); t=r.get('timestamp')
    if not a or not b or not d or not network.count(t) or not t:return None
    if source=='dns_answers' and (r.get('rrtype') not in (1,28) or r.get('class')!=1):return None
    return dict(client_ip=a,destination_ip=b,domain=d,timestamp=t,source=source)

class History:
    def __init__(self,path):self.path=path
    def connect(self):
        c=sqlite3.connect(self.path,timeout=3)
        c.execute('PRAGMA max_page_count=32768')
        c.execute('CREATE TABLE IF NOT EXISTS observations(source TEXT, digest TEXT, seen INTEGER, body TEXT, PRIMARY KEY(source,digest))')
        c.execute('CREATE INDEX IF NOT EXISTS observation_time ON observations(source,seen)')
        c.execute('CREATE TABLE IF NOT EXISTS health(id INTEGER PRIMARY KEY, ts INTEGER, status TEXT)')
        return c
    def ingest(self,snapshot,now):
        data=snapshot.get('data',{}); status=snapshot.get('status',{}); ts=snapshot.get('timestamp')
        if not network.count(ts) or not 0<=now-ts<=30:raise ValueError('stale snapshot')
        with closing(self.connect()) as c,c:
            for source in SOURCES:
                if status.get(source)!='ok':continue
                for r in data.get(source,[])[:120]:
                    v=normalize(source,r)
                    if v is None:continue
                    body=json.dumps(v,sort_keys=True,allow_nan=False); digest=hashlib.sha256(body.encode()).hexdigest()
                    c.execute('INSERT OR IGNORE INTO observations VALUES(?,?,?,?)',(source,digest,now,body))
            c.execute('DELETE FROM observations WHERE seen<?',(now-7*86400,))
            c.execute('DELETE FROM observations WHERE rowid IN (SELECT rowid FROM observations ORDER BY seen DESC,rowid DESC LIMIT -1 OFFSET ?)',(LIMIT,))
            c.execute('INSERT OR REPLACE INTO health VALUES(1,?,?)',(now,json.dumps({s:status.get(s,'unknown') for s in SOURCES})))
    def query(self,hours,now):
        with closing(self.connect()) as c:
            health=c.execute('SELECT ts,status FROM health WHERE id=1').fetchone(); data={}; truncated={}
            for source in SOURCES:
                rows=c.execute('SELECT seen,body FROM observations WHERE source=? AND seen BETWEEN ? AND ? ORDER BY seen DESC,rowid DESC LIMIT 5001',(source,now-hours*3600,now)).fetchall()
                truncated[source]=len(rows)>5000;data[source]=[(t,json.loads(b)) for t,b in rows[:5000]]
        # Aggregate by first observation, not packet time. No historical identity attribution.
        graph=network.build({'data':{'flows':[v for _,v in data['flows']]},'timestamp':now},{},b'',limit=5000)
        names=[v for _,v in data['dns_answers']+data['tls']];names.sort(key=lambda v:v['timestamp'],reverse=True)
        return dict(hours=hours,scope='first_observed_snapshot',last_sync=health[0] if health else None,source_status=json.loads(health[1]) if health else {},truncated=truncated,edges=graph['edges'],nodes=graph['nodes'],domains=names[:1000],domains_truncated=len(names)>1000,flow_rows=len(data['flows']))
    def run(self):
        while True:
            try:
                code,snapshot=soc.fetch('ids')
                if code==200:self.ingest(snapshot,int(time.time()))
            except Exception as e:print('Network history:',type(e).__name__,flush=True)
            time.sleep(15)
