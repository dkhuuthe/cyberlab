"""Root-approved LAN service publishing; never accepts arbitrary nft expressions."""
import ipaddress,json,os,re,subprocess,tempfile
from pathlib import Path
POLICY=Path('/etc/cyberlab/gateway-publish.json')
STATE=Path('/var/lib/cyberlab-access/gateway-publish.json')
NFT='/usr/sbin/nft'
CHAIN='cl_publish_dnat'
PREFIX='cl-publish:'
def read(path,default):
    try:
        with path.open() as f: raw=f.read(65537)
    except FileNotFoundError:return default
    if len(raw)>65536:raise ValueError('gateway config too large')
    return json.loads(raw)
def policies():
    rows=read(POLICY,[])
    if not isinstance(rows,list) or len(rows)>16:raise ValueError('invalid gateway policy')
    ids=set();ports=set()
    for r in rows:
        if not isinstance(r,dict) or set(r)!={'id','source','destination','protocol','listen_port','destination_port'}:raise ValueError('invalid gateway policy fields')
        if not isinstance(r['id'],str) or not re.fullmatch('[a-z0-9-]{1,32}',r['id']):raise ValueError('invalid id')
        n=ipaddress.IPv4Network(r['source']);a=ipaddress.IPv4Address(r['destination']);p=r['protocol'];l=r['listen_port'];d=r['destination_port']
        if not n.subnet_of(ipaddress.IPv4Network('192.168.2.0/24')) or a not in ipaddress.IPv4Network('192.168.50.0/24') or int(a)&255 in (0,1,255):raise ValueError('invalid zone')
        if p not in ('tcp','udp') or type(l) is not int or not 8000<=l<=8999 or l in (8081,8088) or type(d) is not int or not 1<=d<=65535:raise ValueError('invalid or reserved port')
        if r['id'] in ids or (p,l) in ports:raise ValueError('duplicate mapping')
        ids.add(r['id']);check_sockets([x for x in rows if x['id'] in ids]);ports.add((p,l))
        r['source']=str(n);r['destination']=str(a)
    return rows
def run(args,**kw):
    r=subprocess.run(args,text=True,capture_output=True,timeout=5,**kw)
    if r.returncode:raise ValueError('gateway command failed: '+r.stderr[:200])
    return r.stdout
def inspect():return json.loads(run([NFT,'-j','list','table','inet','cyberlab']))['nftables']
def selected():
    v=read(STATE,[])
    if not isinstance(v,list) or len(v)>16 or any(not isinstance(x,str) for x in v):raise ValueError('invalid gateway state')
    return set(v)
def build(rows,objects):
    rules=[x['rule'] for x in objects if 'rule' in x]; chains={x['chain']['name'] for x in objects if 'chain' in x}
    lines=[]
    for r in rules:
        if r.get('comment','').startswith(PREFIX) and r['chain'] in ('prerouting_guard','forward_guard','input_guard'):
            lines.append(f"delete rule inet cyberlab {r['chain']} handle {int(r['handle'])}")
    if CHAIN in chains:lines += [f'flush chain inet cyberlab {CHAIN}',f'delete chain inet cyberlab {CHAIN}']
    if not rows:return '\n'.join(lines)+'\n'
    if 'gateway_dnat' in chains:raise ValueError('remove previous manual gateway_dnat test first')
    # Locate existing terminal guards, not hardcoded handles. Refuse unexpected layout.
    def anchor(chain,needle):
        matches=[r for r in rules if r['chain']==chain and 'drop' in [k for e in r['expr'] for k in e] and needle in json.dumps(r['expr'])]
        if len(matches)!=1:raise ValueError('unexpected firewall guard: '+chain)
        return int(matches[0]['handle'])
    pre=anchor('prerouting_guard','protected_networks');fw=anchor('forward_guard','192.168.2.0')
    lines.append(f'add chain inet cyberlab {CHAIN} {{ type nat hook prerouting priority -110; policy accept; }}')
    for r in rows:
        n,a,p,l,d,i=(r[k] for k in ('source','destination','protocol','listen_port','destination_port','id'))
        orig=f'ct status dnat ct original ip daddr 192.168.2.98 ct original proto-dst {l}'
        reply=f'ip saddr {a} ip daddr {n} {p} sport {d} ct state established ct direction reply {orig}'
        lines += [f'add rule inet cyberlab {CHAIN} iifname "eth0" ip saddr {n} ip daddr 192.168.2.98 {p} dport {l} counter dnat ip to {a}:{d} comment "{PREFIX}{i}:nat"',f'insert rule inet cyberlab prerouting_guard position {pre} iifname "wlan0" {reply} counter accept comment "{PREFIX}{i}:pre"',f'insert rule inet cyberlab forward_guard position {fw} iifname "eth0" oifname "wlan0" ip saddr {n} ip daddr {a} {p} dport {d} ct state new,established ct direction original {orig} counter accept comment "{PREFIX}{i}:in"',f'insert rule inet cyberlab forward_guard position {fw} iifname "wlan0" oifname "eth0" {reply} counter accept comment "{PREFIX}{i}:out"']
    return '\n'.join(lines)+'\n'
def check_sockets(rows):
    for r in rows:
        flag='-lntH' if r['protocol']=='tcp' else '-lnuH'
        if run(['/usr/bin/ss',flag,'sport = :'+str(r['listen_port'])]).strip():raise ValueError('gateway socket conflict')
def apply(rows):
    cmd=build(rows,inspect())
    if cmd.strip():
        run([NFT,'-c','-f','-'],input=cmd);run([NFT,'-f','-'],input=cmd)
def restore():
    if not STATE.exists():return
    ids=selected();rows=[r for r in policies() if r['id'] in ids];check_sockets(rows);apply(rows)
def handle(v):
    rows=policies();ids=selected()
    if v=={'action':'gateway_status'}:
        counters={}
        for x in inspect():
            r=x.get('rule',{});c=r.get('comment','')
            if c.startswith(PREFIX):counters[c]=next((e['counter'] for e in r['expr'] if 'counter' in e),{})
        return {'ok':True,'mappings':[dict(r,enabled=r['id'] in ids,installed=all(PREFIX+r['id']+':'+s in counters for s in ('nat','pre','in','out')),counters={s:counters.get(PREFIX+r['id']+':'+s,{}) for s in ('nat','in','out')}) for r in rows]}
    if set(v)!={'action','id'} or v['action'] not in ('gateway_enable','gateway_disable') or not isinstance(v['id'],str):raise ValueError('invalid gateway action')
    r=next((r for r in rows if r['id']==v['id']),None)
    if r is None:raise ValueError('mapping not approved')
    old=set(ids)
    if v['action']=='gateway_enable':
        # Socket conflict check; root must separately verify Kubernetes/NAT ownership.
        ids.add(r['id']);check_sockets([x for x in rows if x['id'] in ids])
    else:ids.discard(r['id'])
    fd,tmp=tempfile.mkstemp(dir=STATE.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(sorted(ids),f);f.flush();os.fsync(f.fileno())
        apply([r for r in rows if r['id'] in ids])
        try:os.replace(tmp,STATE)
        except OSError:apply([r for r in rows if r['id'] in old]);raise
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return {'ok':True}
