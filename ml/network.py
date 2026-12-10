"""Bounded topology of observed IP flow summaries, not a physical network map."""
import ipaddress, hmac, hashlib, re
from collections import defaultdict

def ip(v):
    try:
        return str(ipaddress.ip_address(v)) if isinstance(v,str) else None
    except ValueError: return None

def zone(addr):
    a=ipaddress.ip_address(addr)
    if a.version==4:
        if a in ipaddress.ip_network("192.168.50.0/24"):return "CyberLab"
        if a in ipaddress.ip_network("192.168.2.0/24"):return "LAN eth0"
    return "Internet candidate" if a.is_global and not a.is_multicast else "Other"

def count(v):
    return type(v) is int and 0 <= v <= 2**53-1

def build(snapshot, risks, key, limit=120):
    data=snapshot.get('data',{}); now=snapshot.get('timestamp'); status=snapshot.get('status',{})
    def rows(name):
        v=data.get(name,[]); return v[:limit] if isinstance(v,list) else []
    inventory=defaultdict(set); latest={}
    for r in rows('devices'):
        if not isinstance(r,dict):continue
        mac=r.get('mac'); t=r.get('snapshot_timestamp'); seen=r.get('last_seen')
        if not isinstance(mac,str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',mac):continue
        if not all(count(x) for x in (now,t,seen)) or not 0<=now-t<=90 or not 0<=now-seen<=300:continue
        mac=mac.lower()
        if mac not in latest or t>latest[mac][0]:latest[mac]=(t,ip(r.get('ip')))
        elif t==latest[mac][0] and ip(r.get('ip'))!=latest[mac][1]:latest[mac]=(t,None)
    for mac,(_,addr) in latest.items():
        if addr:inventory[addr].add(mac)
    riskmap={r['device_id']:r for r in risks.get('devices',[]) if isinstance(r,dict) and 'device_id' in r}
    edges={}; seen=set(); invalid=0; duplicates=0
    for r in rows('flows'):
        if not isinstance(r,dict):invalid+=1;continue
        a,b=ip(r.get('a_ip')),ip(r.get('b_ip')); proto=r.get('protocol')
        fields=('a_to_b_packets','b_to_a_packets','a_to_b_ip_bytes','b_to_a_ip_bytes','start_ms','end_ms','a_port','b_port')
        if not a or not b or a==b or type(proto) is not int or proto not in (6,17) or not all(count(r.get(k)) for k in fields) or r['start_ms']>r['end_ms'] or max(r['a_port'],r['b_port'])>65535:invalid+=1;continue
        identity=(a,b,proto,*(r[k] for k in fields))
        if identity in seen:duplicates+=1;continue
        seen.add(identity)
        forward=a<b; x,y=sorted((a,b)); e=edges.setdefault((x,y),dict(a=x,b=y,a_to_b_bytes=0,b_to_a_bytes=0,a_to_b_packets=0,b_to_a_packets=0,records=0,protocols=set()))
        for suffix,field in [('bytes','ip_bytes'),('packets','packets')]:
            e['a_to_b_'+suffix]+=r[('a_to_b_' if forward else 'b_to_a_')+field];e['b_to_a_'+suffix]+=r[('b_to_a_' if forward else 'a_to_b_')+field]
        e['records']+=1;e['protocols'].add('TCP' if proto==6 else 'UDP')
    links=sorted(edges.values(),key=lambda e:(-(e['a_to_b_bytes']+e['b_to_a_bytes']),e['a'],e['b']))
    for e in links:e['protocols']=','.join(sorted(e['protocols']))
    nodes=[]
    for addr in sorted({v for e in links for v in (e['a'],e['b'])} | set(inventory)):
        macs=inventory.get(addr,set()); d={}; ident=None
        if len(macs)==1:
            ident=hmac.new(key,next(iter(macs)).encode(),hashlib.sha256).hexdigest()[:32];d=riskmap.get(ident,{})
        nodes.append(dict(ip=addr,zone=zone(addr),device_id=ident,identity='ambiguous' if len(macs)>1 else 'recent_inventory' if ident else 'unmapped',risk=d.get('risk'),level=d.get('level','UNKNOWN')))
    return dict(timestamp=now,source_status={k:status.get(k,'unknown') for k in ('flows','devices')},risk_available=bool(risks.get('timestamp')),nodes=nodes,edges=links,invalid=invalid,duplicates=duplicates,flow_rows=len(rows('flows')),scope='recent_snapshot_not_time_window')
