"""Metadata-only advisory inference; strict action allowlist, no execution."""
import json,time
import cases
ACTIONS={'review_dns','review_model','review_baseline','review_signature','review_evidence'}
def evidence(root,ident):
 c=cases.Store(root).get(ident)
 if c['state'] not in ('OPEN','INVESTIGATING'):raise ValueError('Case closed')
 r=c['evidence']['cases'][0]
 return c['revision'],{'signals':[s for s in ('dns','ml','behavior','signature') if s in r['signals']], 'risk':max(0,min(100,r.get('risk',0))) if type(r.get('risk')) is int else None,'timeline_complete':r.get('timeline_complete') is True}
def validate(v):
 if not isinstance(v,dict) or set(v)!={'action','reason','impact'} or not isinstance(v['action'],str) or v['action'] not in ACTIONS:raise ValueError('Policy rejected: only manual review actions allowed')
 for k in ('reason','impact'):
  if not isinstance(v[k],str) or not 1<=len(v[k].strip())<=2000:raise ValueError('Invalid advisory text')
 return {'action':v['action'],'reason':v['reason'],'impact':v['impact'],'policy':'manual_review_only','execution_allowed':False,'protected_infrastructure':'All network changes prohibited','text_trusted':False}
class Diagnostic(ValueError):
 def __init__(self,code,stage):
  super().__init__(code); self.code=code; self.stage=stage

def parse(text):
 import re
 if not isinstance(text,str) or len(text)>12000:raise Diagnostic('OUTPUT_INVALID','parsing')
 text=text.strip()
 m=re.fullmatch(r'```(?:json)?\s*\n?(.*?)\s*```',text,re.S|re.I)
 if m:text=m.group(1).strip()
 def pairs(items):
  d={}
  for k,v in items:
   if k in d:raise ValueError('duplicate key')
   d[k]=v
  return d
 try:return json.loads(text,object_pairs_hook=pairs)
 except (ValueError,RecursionError):raise Diagnostic('JSON_FORMAT_ERROR','parsing') from None

def generate(b,backend,model,config):
 import analyst,distributed,urllib.error,socket
 try:available=analyst.models(backend)
 except Exception:raise Diagnostic('MODEL_DISCOVERY_FAILED','discovery') from None
 if model not in available:raise Diagnostic('MODEL_UNAVAILABLE','discovery')
 prompt='Return only JSON with keys action, reason, impact. Vietnamese reason and impact, each 2-4 specific sentences. Explain evidence limitations, concrete manual checks and possible service impact. Do not invent evidence. Choose one manual review action from '+json.dumps(sorted(ACTIONS))+'. No commands, no network changes. Risk is not probability. Evidence: '+json.dumps(b)
 for attempt in range(2):
  try:
   if backend=='ollama':
    v=distributed.request(backend,'/api/generate',dict(model=model,prompt=prompt,stream=False,format='json',options=dict(num_predict=config['max_tokens'],temperature=.1)),timeout=config['timeout']); text=v['response']; end=v.get('done_reason')
   else:
    v=distributed.request(backend,'/v1/chat/completions',dict(model=model,messages=[dict(role='user',content=prompt)],stream=False,max_tokens=config['max_tokens'],temperature=.1),timeout=config['timeout']); text=v['choices'][0]['message']['content'];end=v['choices'][0].get('finish_reason')
  except urllib.error.HTTPError as e:raise Diagnostic('BACKEND_HTTP_'+str(e.code),'inference') from None
  except (TimeoutError,socket.timeout):raise Diagnostic('INFERENCE_TIMEOUT','inference') from None
  except urllib.error.URLError as e:raise Diagnostic('INFERENCE_TIMEOUT' if isinstance(e.reason,TimeoutError) else 'HOST_CONNECTION_FAILED','inference') from None
  except (ValueError,KeyError,IndexError,TypeError):raise Diagnostic('BACKEND_RESPONSE_INVALID','inference') from None
  if end in ('length','max_tokens'):raise Diagnostic('OUTPUT_TRUNCATED','inference')
  try:obj=parse(text)
  except Diagnostic as e:
   if attempt==0 and e.code=='JSON_FORMAT_ERROR':
    prompt+=' Return a single valid JSON object, no prose or Markdown.';continue
   raise
  try:return validate(obj)
  except ValueError:raise Diagnostic('POLICY_REJECTED','policy') from None
