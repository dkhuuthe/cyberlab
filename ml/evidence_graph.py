"""Read-only graph of saved case evidence and explicitly linked reports."""
import re, json, sqlite3
import cases, investigation_lifecycle as lifecycle, unified_investigations as catalog

def build(root, ident):
    if not isinstance(ident,str) or not re.fullmatch('[0-9a-f]{32}',ident): raise ValueError('invalid case')
    case=cases.Store(root).get(ident)
    nodes=[]; edges=[]; limited=False
    def add(key,kind,label,parent=None,relation=None,**data):
        nonlocal limited
        if len(nodes)>=256: limited=True; return None
        nodes.append(dict(id=key,kind=kind,label=str(label)[:160],**data))
        if parent: edges.append(dict(source=parent,target=key,relation=relation))
        return key
    add('case','case',case['title'],state=case['state'])
    device=case['device_id']; add('device','device',device,'case','case_subject')
    saved=case['evidence']; limited=bool(saved.get('limited'))
    for i,c in enumerate(saved.get('cases',[])[:50]):
        if c.get('device_id')!=device: continue
        for j,event in enumerate(c.get('timeline',[])):
            if not isinstance(event,dict) or event.get('device_id')!=device: continue
            add(f'event:{i}:{j}','observation',event.get('type',event.get('category','Risk event')),'device','recorded_for',timestamp=event.get('timestamp'),source='case_snapshot',pointer=f'/cases/{i}/timeline/{j}')
        for j,h in enumerate(c.get('hypotheses',[])):
            if isinstance(h,dict): add(f'hypothesis:{i}:{j}','hypothesis',h.get('hypothesis','Review signal'),'case','hypothesis_only',source='case_snapshot',pointer=f'/cases/{i}/hypotheses/{j}')
    with lifecycle.db(root) as db:
        links=db.execute('SELECT kind,report_id,ts,note FROM case_links WHERE case_id=? ORDER BY ts DESC,kind,report_id LIMIT 101',(ident,)).fetchall()
    limited |= len(links)>100
    for kind,rid,ts,note in links[:100]:
        r=catalog.query(root,kind,rid); key=f'report:{kind}:{rid}'
        if not add(key,'report',kind+' report','case','manual_association',report_kind=kind,report_id=rid,state=r['state'] if r else 'unavailable',timestamp=ts,note=note): continue
        if not r: continue
        b=r['report']; ev=b.get('evidence',{})
        if not isinstance(ev,dict): continue
        for j,d in enumerate(ev.get('devices',[]) if isinstance(ev.get('devices'),list) else []):
            if isinstance(d,dict) and d.get('device_id')==device:
                k=add(key+f':device:{j}','observation','Matching device in '+kind,key,'report_contains_device',source=kind,pointer=f'/evidence/devices/{j}')
                if k: edges.append(dict(source=k,target='device',relation='exact_device_id'))
        baseline=ev.get('baseline_context',{})
        if isinstance(baseline,dict) and isinstance(baseline.get('devices'),dict) and device in baseline['devices']:
            add(key+':baseline','observation','Saved WiFi baseline context',key,'report_contains_baseline',source=kind,pointer='/evidence/baseline_context/devices/'+device)
    return dict(case_id=ident,revision=case['revision'],nodes=nodes,edges=edges,limited=limited,limitations=['Saved evidence only; no live telemetry search.','Manual links and matching identifiers do not establish causality.','Hypotheses are not observations.','Missing reports may have expired.'])
