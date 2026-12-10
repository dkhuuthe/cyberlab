"""Read-only investigation of the existing bounded risk snapshot."""
import re

def investigate(snapshot, device=''):
    if device and not re.fullmatch(r'[0-9a-f]{32}',device):
        raise ValueError('Invalid device ID')
    cases=[]
    for d in snapshot['devices']:
        if device and d['device_id']!=device: continue
        if not device and d['risk']==0: continue
        events=sorted((r for r in snapshot['timeline'] if r['device_id']==d['device_id']),key=lambda r:r['timestamp'])
        signals=[k for k,v in d['components'].items() if v>0]
        hypotheses=[]
        for k in signals:
            hypotheses.append({'category':k,'hypothesis':{'signature':'Traffic matched a configured rule','behavior':'Traffic deviated from learned baseline','dns':'Unusual DNS activity','ml':'Model flagged unusual features'}.get(k,'Review signal'),'verification':{'signature':'Review original rule and alert','behavior':'Compare baseline and legitimate workload','dns':'Review DNS logs and expected applications','ml':'Review model quality and feature window'}.get(k,'Inspect source evidence')})
        cases.append({'device_id':d['device_id'],'risk':d['risk'],'level':d['level'],'signals':signals,'timeline':events,'hypotheses':hypotheses,'observed_events':d['events'],'timeline_complete':len(events)==d['events'] and not snapshot['truncated']})
    return {'timestamp':snapshot['timestamp'],'window_seconds':snapshot['window_seconds'],'cases':cases[:50],'unassigned_signatures':snapshot['unassigned_signatures'],'unassigned_count':snapshot['unassigned_count'],'limited':snapshot['truncated'] or len(cases)>50 or any(not c['timeline_complete'] for c in cases[:50]) or snapshot['unassigned_count']>len(snapshot['unassigned_signatures']),'limitations':['Risk is not probability of compromise.','Evidence may overlap or be missing.','No automatic response or identity inference.']}
