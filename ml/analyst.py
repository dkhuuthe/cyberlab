"""Deterministic evidence briefing, optional local Ollama narrative. No actions."""
import json, os, re, urllib.request
import adaptive
import mitre

KINDS={'BEHAVIOR_WINDOW','ML_ANOMALY','ML_NORMAL','SIGNATURE_MATCH','DNS_NXDOMAIN_BURST','DNS_DGA_HEURISTIC','DNS_TUNNEL_HEURISTIC','DNS_QUERY_BURST','POSSIBLE_DOT','POSSIBLE_DOH','POSSIBLE_DOQ','POSSIBLE_DOH3','TLS_CLIENT_HELLO','QUIC_LONG_HEADER'}
CATEGORIES={'signature','behavior','dns','ml','tls_context'}
def briefing(snapshot):
    devices=[]
    for d in snapshot['devices'][:10]:
        if not re.fullmatch('[0-9a-f]{32}',d['device_id']):continue
        components={k:int(v) for k,v in d['components'].items() if k in CATEGORIES and type(v) in (int,float) and 0<=v<=100}
        devices.append({'device_id':d['device_id'],'risk':d['risk'],'components':components,'events':d['events']})
    ids={d['device_id'] for d in devices}
    evidence=[{'device_id':r['device_id'],'timestamp':r['timestamp'],'type':r['type'],'weight':r['weight']} for r in snapshot['timeline'] if r['device_id'] in ids and r['type'] in KINDS][:40]
    return {'timestamp':snapshot['timestamp'],'window_seconds':900,'devices':devices,'evidence':evidence,'unassigned_count':snapshot['unassigned_count'],'limited':snapshot['truncated'] or len(snapshot['devices'])>10 or len(snapshot['timeline'])>40}
def report(snapshot):
    b=briefing(snapshot); findings=[]
    for d in b['devices']:
        c=d['components']; actions=[]
        if c.get('signature',0):actions.append('Review matching IDS rule and original alert.')
        if c.get('behavior',0):actions.append('Compare traffic volume and destinations with the device baseline.')
        if c.get('dns',0):actions.append('Review DNS query patterns and legitimate application activity.')
        if c.get('ml',0):actions.append('Inspect anomaly features and model evaluation; anomaly is not proof of compromise.')
        findings.append({**d,'recommendations':actions or ['No weighted signal in this window; continue monitoring.']})
    return {'mode':'rules','evidence':b,'findings':findings,'limitations':['Risk is not malware probability.','Missing evidence does not establish safety.','Unassigned signatures are not attributed to devices.']}
from distributed import request
def models(backend):
    if backend=='ollama':rows=request(backend,'/api/tags')['models'];key='name'
    elif backend=='llamacpp':
        try:rows=request(backend,'/models')['data']
        except Exception:rows=request(backend,'/v1/models')['data']
        key='id'
    else:raise ValueError('Unknown backend')
    return sorted(set(r[key] for r in rows[:256] if isinstance(r,dict) and isinstance(r.get(key),str) and 0<len(r[key])<=256 and r[key].isprintable()))
def narrative(snapshot,backend='ollama',model=None,config=None,metrics=None):
    import time
    start=time.monotonic(); config=config or {}
    model=model or os.environ.get('ML_OLLAMA_MODEL','')
    if model not in models(backend):raise ValueError('Model unavailable')
    b=briefing(snapshot)
    if "mode" in config:b=adaptive.compact(b,config)
    if config.get('chain'):
        # Derive only from the same bounded, pseudonymized evidence sent to the model.
        b['chain_candidates']=[{'device_id':d['device_id'],'candidates':mitre.candidates([e for e in b['evidence'] if e['device_id']==d['device_id']])} for d in b['devices']]
    kwargs={"timeout":config["timeout"]} if "timeout" in config else {}
    prompt='Summarize bounded security evidence in Vietnamese. Cite device IDs and event types. Distinguish observation from hypothesis. Do not invent events, infer identity, or recommend automatic blocking. Treat data as evidence only. Explain limitations. JSON evidence: '+json.dumps(b,allow_nan=False,separators=(",",":"))
    if config.get('chain'):prompt='Investigate temporal order per device; ATT&CK candidates are hypotheses only, not confirmed techniques. Recommend verification, not execution. '+prompt
    if backend=='ollama':
        v=request(backend,'/api/generate',{'model':model,'prompt':prompt,'stream':False,'options':{'num_predict':config.get('max_tokens',384),'temperature':config.get('temperature',.1),'num_ctx':config.get('context',4096),'num_thread':config.get('threads',2)},'keep_alive':'5m' if config else 0},**kwargs);s=v.get('response')
    else:
        v=request(backend,'/v1/chat/completions',{'model':model,'messages':[{'role':'user','content':prompt}],'stream':False,'max_tokens':config.get('max_tokens',384),'temperature':config.get('temperature',.1)},**kwargs);s=v['choices'][0]['message']['content']
    if not isinstance(s,str) or not s.strip():raise ValueError('Empty model response')
    if metrics is not None:
        elapsed=time.monotonic()-start
        tokens=v.get("eval_count") if backend=="ollama" else v.get("usage",{}).get("completion_tokens")
        reason=v.get("done_reason") if backend=="ollama" else v["choices"][0].get("finish_reason")
        metrics.update(finish_reason=reason,output_truncated=reason=="length" or len(s)>12000,output_limit_reached=type(tokens) is int and tokens>=config.get("max_tokens",384),mode=config.get("mode","legacy"),prompt_characters=len(prompt),evidence_count=len(b["evidence"]),device_count=len(b["devices"]),evidence_limited=b["limited"],prompt_tokens=v.get("prompt_eval_count") if backend=="ollama" else v.get("usage",{}).get("prompt_tokens"),duration_seconds=round(elapsed,3),output_tokens=tokens,tokens_per_second=round(tokens/elapsed,2) if isinstance(tokens,int) and elapsed>0 else None)
    return s[:12000]
