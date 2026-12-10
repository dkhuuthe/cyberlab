"""Administrator-provisioned endpoint allowlist. No URLs accepted from HTTP clients."""
import contextvars,json,os,re,ssl,urllib.request,urllib.error,time
from pathlib import Path
from urllib.parse import urlsplit
from contextlib import contextmanager
selected=contextvars.ContextVar('llm_server',default='local')
@contextmanager
def use(server):
    token=selected.set(server)
    try:yield
    finally:selected.reset(token)
def profiles():
    p=Path(os.environ.get('ML_SERVERS','/etc/cyberlab/llm-servers.json'))
    rows=json.loads(p.read_text()) if p.exists() else {}
    if not isinstance(rows,dict) or len(rows)>16:raise ValueError('Invalid registry')
    for k,v in rows.items():
        if not re.fullmatch('[a-zA-Z0-9_-]{1,32}',k) or k=='local' or not isinstance(v,dict) or v.get('backend') not in ('ollama','llamacpp'):raise ValueError('Invalid profile')
        if 'node_id' in v and (not isinstance(v['node_id'],str) or not re.fullmatch('[A-Za-z0-9_-]{1,32}',v['node_id'])):raise ValueError('Invalid node mapping')
        if 'inference_timeout' in v and (type(v['inference_timeout']) is not int or not 60<=v['inference_timeout']<=1800):raise ValueError('Invalid inference timeout')
        u=urlsplit(v['url'])
        if u.scheme not in ('http','https') or not u.hostname or u.username or u.password or u.path not in ('','/') or u.query or u.fragment:raise ValueError('Invalid endpoint')
        if u.scheme=='http' and u.hostname!='127.0.0.1':raise ValueError('Remote HTTP forbidden; use HTTPS or SSH tunnel')
        if v.get('api_key') and u.scheme!='https' and u.hostname!='127.0.0.1':raise ValueError('Unsafe credentials')
        if v.get('fallback') and v['fallback'] not in rows:raise ValueError('Unknown fallback')
    return rows
def public():
    return [{'id':'local','backend':'both','fallback':None}]+[{'id':k,'backend':v['backend'],'fallback':v.get('fallback')} for k,v in profiles().items()]
def profile(backend):
    ident=selected.get()
    if ident=='local':return {'url':'http://127.0.0.1:'+str(int(os.environ.get('ML_LLAMA_PORT',8080)) if backend=='llamacpp' else 11434),'backend':backend}
    v=profiles()[ident]
    if v['backend']!=backend:raise ValueError('Backend mismatch')
    return v
def request(backend,path,payload=None,*,timeout=None):
    v=profile(backend); timeout=3 if payload is None else (timeout if timeout is not None else v.get("inference_timeout",600))
    if type(timeout) is not int or not 1<=timeout<=1800:raise ValueError("Invalid timeout")
    headers={'Content-Type':'application/json'}
    if v.get('api_key'):headers['Authorization']='Bearer '+v['api_key']
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**kw):return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=v.get('ca_file'))))
    req=urllib.request.Request(v['url'].rstrip('/')+path,data=None if payload is None else json.dumps(payload).encode(),headers=headers)
    with opener.open(req,timeout=timeout) as r:raw=r.read(262145)
    if len(raw)>262144:raise ValueError('Response too large')
    return json.loads(raw)
