"""Read-only LLM runtime polling, independent of hardware agent."""
import time, threading, urllib.error, json
from concurrent.futures import ThreadPoolExecutor
import distributed

def describe_error(e):
    if isinstance(e, urllib.error.HTTPError):
        code=e.code; hint={400:'Invalid request',401:'Authentication required',403:'Access denied',404:'Endpoint or model not found',503:'Server not ready'}.get(code,'HTTP request failed')
        try:
            raw=json.loads(e.read(8192)); msg=raw.get('error',{}); msg=msg.get('message','') if isinstance(msg,dict) else msg
            if isinstance(msg,str):
                for needle,label in [('model is not loaded','Model is not loaded'),('context','Possible context limit'),('chat template','Chat template error')]:
                    if needle in msg.lower(): hint=label; break
        except Exception: pass
        return f'HTTP {code}: {hint}'
    if isinstance(e,TimeoutError) or isinstance(getattr(e,'reason',None),TimeoutError):return 'Request timed out'
    if isinstance(e,urllib.error.URLError):return 'Endpoint unreachable; check tunnel'
    if isinstance(e,ValueError) and str(e)=='Model unavailable':return 'Model not in discovery list'
    return 'Request failed: '+type(e).__name__

def poll(item):
    ident,p=item; backend=p['backend']; start=time.monotonic(); out={'id':ident,'backend':backend,'node_id':p.get('node_id'),'models':[],'checked':int(time.time()),'state':'unknown','checks':{}}
    with distributed.use(ident):
        def get(path):
            t=time.monotonic()
            try:
                data=distributed.request(backend,path);out['checks'][path]={'state':'ok','latency_ms':round((time.monotonic()-t)*1000)};return data
            except Exception as e:
                out['checks'][path]={'state':'error','error':describe_error(e)};return None
        if backend=='llamacpp':
            health=get('/health'); rows=get('/models'); router=isinstance(rows,dict) and isinstance(rows.get('data'),list)
            if not router:rows=get('/v1/models')
            if isinstance(rows,dict) and isinstance(rows.get('data'),list):
                for r in rows['data'][:256]:
                    if not isinstance(r,dict) or not isinstance(r.get('id'),str):continue
                    s=r.get('status',{}); s=s if isinstance(s,dict) else {}; state=s.get('value','unknown')
                    if s.get('failed') is True:state='error'
                    if state not in ('loaded','unloaded','loading','sleeping','downloading','error'):state='unknown'
                    out['models'].append({'id':r['id'][:256],'state':state})
                out['state']='online'
            elif isinstance(health,dict):out['state']='online'
            out['mode']='router' if router else 'unknown'
        else:
            tags=get('/api/tags'); running=get('/api/ps')
            def names(v):return {r['name'][:256] for r in v['models'][:256] if isinstance(r,dict) and isinstance(r.get('name'),str)} if isinstance(v,dict) and isinstance(v.get('models'),list) else None
            a,b=names(tags),names(running)
            if a is not None or b is not None:
                out['state']='online';out['models']=[{'id':m,'state':'unknown' if b is None else 'loaded' if m in b else 'unloaded'} for m in sorted((a or set())|(b or set()))][:256]
        if out['state']=='unknown':out['state']='probe failed'
    out['latency_ms']=round((time.monotonic()-start)*1000);return out

class Monitor:
    def __init__(self):self.value={'state':'starting','profiles':[]};self.lock=threading.Lock()
    def snapshot(self):
        with self.lock:return self.value
    def run(self):
        while True:
            try:
                with ThreadPoolExecutor(max_workers=4) as pool: rows=list(pool.map(poll,distributed.profiles().items()))
                v={'state':'ok','profiles':rows,'updated':int(time.time())}
            except Exception:v={'state':'invalid registry or probe error','profiles':[]}
            with self.lock:self.value=v
            time.sleep(30)
monitor=Monitor()
