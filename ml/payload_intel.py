"""Bounded offline quality and allowlisted DPI evidence. No payload persistence."""
import struct, sqlite3, json, time
from collections import Counter
from contextlib import closing
import packet_api, analyst, distributed

def quality(path):
    with path.open('rb') as f:
        h=f.read(24)
        if len(h)!=24 or h[:4]!=b'\xd4\xc3\xb2\xa1':raise ValueError('unsupported PCAP')
        major,minor=struct.unpack_from('<HH',h,4); snap,link=struct.unpack_from('<II',h,16)
        if (major,minor,link)!=(2,4,1) or not 1<=snap<=4096:raise ValueError('invalid PCAP header')
        count=cut=wire=stored=maximum=0; sizes=Counter()
        while True:
            r=f.read(16)
            if not r:break
            if len(r)!=16:raise ValueError('partial record')
            _,us,n,w=struct.unpack('<IIII',r)
            if us>=1000000 or n>snap or n>w or len(f.read(n))!=n:raise ValueError('invalid record')
            count+=1;cut+=n<w;wire+=w;stored+=n;maximum=max(maximum,w);sizes[n]+=1
        return dict(snaplen=snap,packets=count,truncated=cut,wire_bytes=wire,captured_bytes=stored,max_original=maximum,complete_percent=round(100*(count-cut)/count,2) if count else None, sizes=[dict(bytes=k,count=v) for k,v in sizes.most_common(12)])

def integer(v,maximum=2**53-1):
    if type(v) is not int or not 0<=v<=maximum:raise ValueError('invalid numeric evidence')
    return v

def evidence(v,q):
    rows=v['rows']; findings=v['findings']
    if len(rows)>512 or len(findings)>512:raise ValueError('evidence limit')
    protocols=Counter();partial=limited=0
    for r in rows:
        p=r['protocol'];protocols[p if p in ('HTTP candidate','TLS record candidate','SSH banner','unknown') else 'unknown']+=1
        partial+=r['partial'] is True;limited+=r['bytes']==65536
    safe=[]
    for r in findings:
        if r['severity'] not in ('LOW','MEDIUM','HIGH') or r['scope'] not in ('stream','http_uri','http_body'):raise ValueError('invalid finding')
        safe.append(dict(rule_id=integer(r['rule_id']),stream=integer(r['stream'],256),direction=integer(r['direction'],1),severity=r['severity'],scope=r['scope'],offset=integer(r['offset'],65536),length=integer(r['length'],256)))
    return dict(packets=integer(q['packets']),truncated=integer(q['truncated']),snaplen=integer(q['snaplen'],4096),streams=integer(v['stream_count'],256),inspected_bytes=integer(v['inspected_bytes'],33554432),directions=len(rows),partial=partial,at_buffer_limit=limited,protocols=dict(protocols),findings=safe,skipped_segments=integer(v['skipped_segments']),capped=v['capped'] is True)

def report(b):
    notes=[]
    if b['truncated']:notes.append('Frames truncated: repeat capture with suitable snaplen.')
    if b['partial'] or b['skipped_segments'] or b['at_buffer_limit']:notes.append('Incomplete stream coverage; absence of matches is not proof of safety.')
    if b['protocols'].get('TLS record candidate') or b['protocols'].get('SSH banner'):notes.append('Encrypted protocol candidates: application plaintext not inspected.')
    if not b['findings']:notes.append('No signature match in inspected regions; no conclusion about uninspected data.')
    else:notes.append('Candidate matches require rule review and independent verification; no automatic attribution or blocking.')
    return notes

def collect(root,s):
    v=packet_api.dpi(s);q=quality(packet_api.path(s));b=evidence(v,q)
    with closing(sqlite3.connect(root/'dpi-history.sqlite')) as db,db:
        db.execute('CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, ts INTEGER, session TEXT, body TEXT)')
        db.execute('INSERT INTO reports(ts,session,body) VALUES(?,?,?)',(int(time.time()),s,json.dumps(b)))
        db.execute('DELETE FROM reports WHERE id NOT IN (SELECT id FROM reports ORDER BY id DESC LIMIT 200)')
    return dict(quality=q,evidence=b,notes=report(b))

def history(root):
    p=root/'dpi-history.sqlite'
    if not p.exists():return []
    with closing(sqlite3.connect(p)) as db:
        return [dict(id=i,timestamp=t,session=s,evidence=json.loads(b)) for i,t,s,b in db.execute('SELECT id,ts,session,body FROM reports ORDER BY id DESC LIMIT 50')]

def narrative(b,backend,model,config,metrics=None):
    start=time.monotonic()
    if model not in analyst.models(backend):raise ValueError('Model unavailable')
    # Only constructed numeric/enumerated evidence; no session identifier or user strings.
    compact={**b,'findings':b['findings'][:config['evidence_limit']], 'finding_count':len(b['findings'])}
    prompt='Analyze offline DPI metadata in Vietnamese. Return three short plain-text sections: observations, limitations, verification. Do not output JSON. Distinguish candidate matches, incomplete coverage and encrypted traffic. Do not infer identity, malware, ATT&CK technique or recommend automatic blocking. No match does not prove safety. Evidence: '+json.dumps(compact,separators=(',',':'))
    if backend=='ollama':
        v=distributed.request(backend,'/api/generate',dict(model=model,prompt=prompt,stream=False,options=dict(num_predict=config['max_tokens'],temperature=.1)),timeout=config['timeout']);text=v['response']
    else:
        v=distributed.request(backend,'/v1/chat/completions',dict(model=model,messages=[dict(role='user',content=prompt)],stream=False,max_tokens=config['max_tokens'],temperature=.1),timeout=config['timeout']);text=v['choices'][0]['message']['content']
    if not isinstance(text,str) or not text.strip():raise ValueError('Empty response')
    if metrics is not None:
        elapsed=time.monotonic()-start
        usage=v.get('usage') or {}
        tokens=v.get('eval_count') if backend=='ollama' else usage.get('completion_tokens')
        reason=v.get('done_reason') if backend=='ollama' else v['choices'][0].get('finish_reason')
        metrics.update(mode=config['mode'],prompt_characters=len(prompt),evidence_count=len(compact['findings']),evidence_limited=len(b['findings'])>len(compact['findings']),prompt_tokens=v.get('prompt_eval_count') if backend=='ollama' else usage.get('prompt_tokens'),output_tokens=tokens,duration_seconds=round(elapsed,3),finish_reason=reason if reason in ('stop','length','eos','end_turn') else None,output_truncated=reason=='length' or len(text)>12000,output_limit_reached=type(tokens) is int and tokens>=config['max_tokens'])
    return text[:12000]
