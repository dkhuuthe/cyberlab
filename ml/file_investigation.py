"""Bounded metadata-only investigation; no attribution or automated actions."""
import json,time
from collections import Counter

def briefing(rows):
    safe=[]
    for r in rows[:64]:
        n=r.get('bytes'); verdict=r.get('verdict')
        if type(n) is not int or not 0<n<=33554432 or verdict not in ('unknown','known_benign','suspicious','known_malicious'):continue
        safe.append(dict(bytes=n,verdict=verdict,range_response=r.get('range_response') is True,multipart=r.get('multipart') is True))
    return {'rows':safe,'counts':dict(Counter(r['verdict'] for r in safe)), 'total_bytes':sum(r['bytes'] for r in safe),'device_attribution':'unavailable'}

def narrative(b,backend,model,config,metrics):
    import analyst,distributed
    start=time.monotonic()
    if model not in analyst.models(backend):raise ValueError('Model unavailable')
    compact={**b,'rows':b['rows'][:config['evidence_limit']]}
    prompt='Analyze HTTP body reputation metadata in Vietnamese. Three short sections: observations, limitations, manual verification. Unknown is not safe. Local verdict is not independent proof. Range or multipart is not necessarily a whole file. No device attribution, no automatic actions. Evidence: '+json.dumps(compact,separators=(',',':'))
    if backend=='ollama':
        v=distributed.request(backend,'/api/generate',dict(model=model,prompt=prompt,stream=False,options=dict(num_predict=config['max_tokens'],temperature=.1)),timeout=config['timeout']); text=v['response']; reason=v.get('done_reason')
    else:
        v=distributed.request(backend,'/v1/chat/completions',dict(model=model,messages=[dict(role='user',content=prompt)],stream=False,max_tokens=config['max_tokens'],temperature=.1),timeout=config['timeout']); text=v['choices'][0]['message']['content'];reason=v['choices'][0].get('finish_reason')
    if not isinstance(text,str) or not text.strip():raise ValueError('Empty response')
    metrics.update(duration_seconds=round(time.monotonic()-start,3),evidence_count=len(compact['rows']),output_truncated=reason=='length' or len(text)>12000)
    return text[:12000]
