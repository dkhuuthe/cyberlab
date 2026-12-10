"""Local model registry and bounded settings; no process execution."""
import json, os, tempfile, time
from pathlib import Path
import analyst
import distributed
DEFAULT=dict(backend='ollama',model='',temperature=.1,max_tokens=384,context=4096,threads=2)
def validate(v):
    if set(v)!=set(DEFAULT) or v['backend'] not in ('ollama','llamacpp') or not isinstance(v['model'],str) or not 0<len(v['model'])<=256:raise ValueError('Invalid model settings')
    for k,lo,hi in [('temperature',0,1),('max_tokens',32,1024),('context',512,8192),('threads',1,4)]:
        x=v[k]
        if type(x) not in ((int,float) if k=='temperature' else (int,)) or not lo<=x<=hi:raise ValueError('Invalid '+k)
    return dict(v)
def settings_name():
    ident=distributed.selected.get()
    if ident!='local' and ident not in distributed.profiles():raise ValueError('Unknown server')
    return 'llm-settings.json' if ident=='local' else 'llm-settings-'+ident+'.json'
def settings(root):
    p=Path(root)/settings_name()
    return validate(json.loads(p.read_text())) if p.exists() else dict(DEFAULT)
def save(root,v):
    v=validate(v)
    if v['model'] not in analyst.models(v['backend']):raise ValueError('Model unavailable')
    fd,p=tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd,'w') as f:json.dump(v,f);f.flush();os.fsync(f.fileno())
        os.replace(p,Path(root)/settings_name())
    finally:
        if os.path.exists(p):os.unlink(p)
    return v
def registry(backend):
    if backend=='llamacpp':
        try:
            rows=analyst.request(backend,'/models')['data']
            return {'lifecycle':True,'models':[{'id':r['id'],'status':r.get('status',{}).get('value','unknown')} for r in rows[:256] if isinstance(r.get('id'),str)]}
        except Exception:return {'lifecycle':False,'models':[{'id':m,'status':'served'} for m in analyst.models(backend)]}
    if backend!='ollama':raise ValueError('Unknown backend')
    names=analyst.models(backend); running={r['name'] for r in analyst.request(backend,'/api/ps')['models']}
    return {'lifecycle':True,'models':[{'id':m,'status':'loaded' if m in running else 'unloaded'} for m in names]}
def lifecycle(backend,model,action):
    if action not in ('load','unload'):raise ValueError('Invalid action')
    r=registry(backend)
    if not r['lifecycle'] or model not in [x['id'] for x in r['models']]:raise ValueError('Lifecycle unavailable')
    if backend=='ollama':return analyst.request(backend,'/api/generate',{'model':model,'stream':False,'keep_alive':'5m' if action=='load' else 0})
    result=analyst.request(backend,'/models/'+action,{'model':model})
    if result.get('success') is not True:raise ValueError('Router rejected action')
    return result
def host_stats():
    mem={}
    for line in Path('/proc/meminfo').read_text().splitlines():
        k,_,v=line.partition(':')
        if k in ('MemTotal','MemAvailable'):mem[k]=int(v.split()[0])
    return {'memory_total_kib':mem.get('MemTotal'),'memory_available_kib':mem.get('MemAvailable'),'load_average':list(os.getloadavg())}
