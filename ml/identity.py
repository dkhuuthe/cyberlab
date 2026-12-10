"""Current inventory labels only; never used for scoring or LLM input."""
import time, re, hmac, hashlib
import network, access

def resolve(snapshot,key,now=None):
    now=int(time.time()) if now is None else now
    ts=snapshot.get('timestamp')
    if type(ts) is not int or not 0<=now-ts<=30 or snapshot.get('status',{}).get('devices')!='ok':return {}
    nodes=network.build(snapshot,{},key)['nodes']
    access.names(snapshot,nodes,key)
    macs={}
    for r in snapshot.get('data',{}).get('devices',[])[:120]:
        if not isinstance(r,dict):continue
        m=r.get('mac')
        if isinstance(m,str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',m):
            m=m.lower();macs[hmac.new(key,m.encode(),hashlib.sha256).hexdigest()[:32]]=m
    result={}
    for n in nodes:
        d=n['device_id']
        if d and d in macs:
            result[d]={'hostname':n['hostname'],'ip':n['ip'],'mac':macs[d],'hostname_source':n['hostname_source'],'identity_as_of':ts}
    return result

def enrich(report, identities):
    report=dict(report)
    for field in ('cases','devices','timeline','rows'):
        if field not in report:continue
        report[field]=[dict(r) for r in report[field]]
        for row in report[field]:
            row.update(identities.get(row.get('device_id'),{'hostname':None,'ip':None,'mac':None,'hostname_source':'unknown','identity_as_of':None}))
    return report


def monitor(snapshot,labels,key):
    # Only explicit MAC fields; never infer historical identity from IP.
    result=dict(snapshot);result['data']={}
    for source,rows in snapshot.get('data',{}).items():
        if not isinstance(rows,list):continue
        out=[]
        for row in rows:
            if not isinstance(row,dict):continue
            r=dict(row);m=r.get('source_mac') if source=='alerts' else r.get('mac')
            if source=='alerts' and not m:m=r.get('mac')
            if isinstance(m,str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',m):
                d=hmac.new(key,m.lower().encode(),hashlib.sha256).hexdigest()[:32]
                r['device_id']=d;label=labels.get(d,{})
                r['device_hostname']=label.get('hostname');r['device_current_ip']=label.get('ip');r['device_mac']=m.lower();r['identity_as_of']=label.get('identity_as_of')
            out.append(r)
        result['data'][source]=out
    return result
