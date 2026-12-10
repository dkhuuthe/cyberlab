"""Read-only node polling, isolated from inference requests."""
import resources
import json, os, re, time, threading, urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None

def profiles():
    p=Path(os.environ.get('ML_NODES','/etc/cyberlab/ai-nodes.json'))
    if not p.exists(): return {}
    with p.open('rb') as f: raw=f.read(65537)
    if len(raw)>65536: raise ValueError('registry too large')
    rows=json.loads(raw)
    if not isinstance(rows,dict) or len(rows)>16: raise ValueError('invalid registry')
    for k,v in rows.items():
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}',k) or not isinstance(v,dict): raise ValueError('invalid node')
        u=urlsplit(v['url'])
        if u.scheme!='http' or u.hostname!='127.0.0.1' or not u.port or u.username or u.password or u.path not in ('','/') or u.query or u.fragment: raise ValueError('loopback tunnel required')
        if not re.fullmatch(r'[A-Za-z0-9]{32,256}',v['token']): raise ValueError('invalid token')
    return rows

def poll(item):
    k,v=item; start=time.monotonic()
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        req=urllib.request.Request(v['url'].rstrip('/')+'/v1/metrics',headers={'Authorization':'Bearer '+v['token']})
        with opener.open(req,timeout=3) as r: raw=r.read(65537)
        if len(raw)>65536: raise ValueError('response too large')
        data=json.loads(raw,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))
        if data['schema']!='cyberlab.node.v1': raise ValueError('schema')
        fields=('timestamp','cpu_percent','logical_cpus','load','ram_total_kib','ram_available_kib','swap_total_kib','swap_free_kib','uptime_seconds','temperatures','gpu')
        return {'id':k,'state':'online','checked':int(time.time()),'latency_ms':round((time.monotonic()-start)*1000),'metrics':{f:data.get(f) for f in fields}}
    except Exception: return {'id':k,'state':'unreachable','checked':int(time.time())}

class Monitor:
    def __init__(self): self.lock=threading.Lock(); self.value={'nodes':[],'state':'starting'}
    def snapshot(self):
        with self.lock: return self.value
    def run(self):
        while True:
            try:
                with ThreadPoolExecutor(max_workers=4) as pool: rows=list(pool.map(poll,profiles().items()))
                value={'nodes':rows,'state':'ok','updated':int(time.time())}
                try: resources.history.record(rows); value['history_status']='ok'
                except Exception: value['history_status']='error'
            except Exception: value={'nodes':[],'state':'invalid registry'}
            with self.lock: self.value=value
            time.sleep(15)
monitor=Monitor()
