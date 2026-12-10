"""Read-only, metadata-only task snapshot. No task execution or cancellation."""
import time

def row(name, value, now, clock='wall'):
    state=value.get('state','unknown')
    if state not in ('idle','running','cancelling','done','failed','failed/interrupted','interrupted','cancelled','timeout','unknown','unavailable'): state='unknown'
    result={'name':name,'state':state}
    kind=value.get('kind')
    if kind in ('train','export','learning','dpi'):result['kind']=kind
    start=value.get('started')
    if state in ('running','cancelling') and type(start) in (int,float):
        elapsed=(time.monotonic() if clock=='mono' else now)-start
        if 0<=elapsed<86400*30:result['elapsed_seconds']=round(elapsed,1)
    return result

def snapshot(role, ml, analyst, payload, file_ai, capture, now=None):
    now=time.time() if now is None else now
    rows=[row('ML / training',ml,now)]
    if role=='admin' or analyst.get('kind')!='dpi':rows.append(row('AI analyst / lifecycle',analyst,now,'mono'))
    if role=='admin':
        rows.extend([row('Payload AI',payload,now,'mono'),row('File AI',file_ai,now)])
        if capture is None: c={'state':'unavailable'}
        elif capture.get('active'):c=next((x for x in capture.get('sessions',[]) if x.get('id')==capture['active']),{'state':'running'})
        else:c=next(iter(capture.get('sessions',[])),{'state':'idle'})
        rows.append(row('Packet capture',c,now))
    return {'timestamp':int(now),'tasks':rows}
