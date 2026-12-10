"""Bounded analysis profiles; no external tokenizer or automatic actions."""
import json
MODES={'quick':(3,6,256,300),'standard':(6,16,512,600),'deep':(10,40,1024,1200)}
def options(mode,config=None,timeout=None):
    if not isinstance(mode,str) or mode not in MODES:raise ValueError('Invalid analysis mode')
    d,e,o,t=MODES[mode]; c=dict(config or {})
    if timeout is not None:t=timeout
    if type(t) is not int or not 60<=t<=1800:raise ValueError('Invalid inference timeout')
    c.update(mode=mode,device_limit=d,evidence_limit=e,max_tokens=min(o,c.get('max_tokens',o)),timeout=t)
    return c

def compact(b,c):
    devices=sorted(b['devices'],key=lambda d:-d['risk'])[:c['device_limit']]
    ids={d['device_id'] for d in devices}
    evidence=sorted((r for r in b['evidence'] if r['device_id'] in ids),key=lambda r:(-r['weight'],-r['timestamp']))[:c['evidence_limit']]
    return {**b,'devices':devices,'evidence':evidence,'limited':b['limited'] or len(devices)<len(b['devices']) or len(evidence)<len(b['evidence'])}
