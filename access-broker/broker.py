#!/usr/bin/python3
"""Root-owned narrow nftables broker. No arbitrary commands or rules."""
import gateway
import tempfile,socket,struct,os,json,ipaddress,subprocess,pwd,re,time
from collections import deque
AUDIT=deque(maxlen=100)
from pathlib import Path
CONFIG=Path('/etc/cyberlab/access-policy.json')
SOCKET='/run/cyberlab-access/control.sock'
NFT='/usr/sbin/nft'
def endpoint(v,net,excluded):
    a=ipaddress.IPv4Address(v); n=ipaddress.IPv4Network(net)
    if a not in n or a in (n.network_address,n.broadcast_address) or str(a) in excluded:raise ValueError('endpoint not permitted')
    return str(a)
def validate(v,policy):
    if set(v)-{'direction'} != {'action','source','destination','protocol','port','minutes'}:raise ValueError('invalid fields')
    if v['action'] not in ('open','close','renew','permanent','revoke_permanent'):raise ValueError('invalid action')
    inbound=ipaddress.IPv4Address(v['source']) in ipaddress.IPv4Network('192.168.2.0/24')
    direction='inbound' if inbound else 'outbound'
    if v.get('direction',direction)!=direction:raise ValueError('direction mismatch')
    lan=('192.168.2.0/24',{'192.168.2.1','192.168.2.98'});lab=('192.168.50.0/24',{'192.168.50.1'})
    a=endpoint(v['source'],*(lan if inbound else lab));b=endpoint(v['destination'],*(lab if inbound else lan))
    p=v['protocol'];port=v['port'];m=v['minutes']
    if p not in ('tcp','udp') or type(port) is not int or not 1<=port<=65535 or type(m) is not int or not 1<=m<=60:raise ValueError('invalid service or duration')
    if v['action'] not in ('close','revoke_permanent') and not any(permits(x,a,b,p,port) for x in policy['allowed']):raise ValueError('Port not approved for this source/destination/protocol in root policy')
    return a,b,p,port,m

def permits(x,a,b,p,port):
    if (x['source'],x['destination'],x['protocol'])!=(a,b,p):return False
    if 'port' in x:return x['port']==port
    return x['port_min']<=port<=x['port_max']

def nft(command):
    r=subprocess.run([NFT,'-f','-'],input=command,text=True,capture_output=True,timeout=2)
    if r.returncode:
        print('nft error:',r.stderr.strip()[:2048],flush=True)
        raise ValueError('nft operation failed; inspect firewall configuration')
    return r.stdout

SETS=('access_tcp','access_udp','access_in_tcp','access_in_udp')
PERM=tuple(n+'_perm' for n in SETS)
STATE=Path('/var/lib/cyberlab-access/control.json')
def policy_read():
    with CONFIG.open() as f: raw=f.read(65537)
    if len(raw)>65536:raise ValueError('policy too large')
    p=json.loads(raw)
    if not isinstance(p,dict) or not isinstance(p.get('allowed'),list) or len(p['allowed'])>256:raise ValueError('invalid root policy')
    for t in p['allowed']:
        if not isinstance(t,dict):raise ValueError('invalid root tuple')
        keys=set(t); base={'source','destination','protocol'}
        if keys==base|{'port'}:lo=hi=t['port']
        elif keys==base|{'port_min','port_max'}:lo,hi=t['port_min'],t['port_max']
        else:raise ValueError('invalid root tuple')
        if type(lo) is not int or type(hi) is not int or not 1<=lo<=hi<=65535:raise ValueError('invalid root port range')
        for port in (lo,hi):
            validate(dict(source=t['source'],destination=t['destination'],protocol=t['protocol'],port=port,action='close',minutes=1),{'allowed':[]})
    return p

def active_rows():
    rows=[]
    for name in SETS+PERM:
        r=subprocess.run([NFT,'-j','list','set','inet','cyberlab',name],text=True,capture_output=True,timeout=2)
        if r.returncode:raise ValueError('nft status failed: '+name)
        sets=[x['set'] for x in json.loads(r.stdout)['nftables'] if 'set' in x]
        if len(sets)!=1:raise ValueError('unexpected nft set response')
        for item in sets[0].get('elem',[]):
            e=item.get('elem',item); val=e.get('val',e)['concat']; a,b,port=val
            if len(val)!=3 or type(port) is not int:raise ValueError('unexpected nft element')
            rows.append(dict(source=a,destination=b,port=port,protocol=name.removesuffix('_perm').rsplit('_',1)[1],direction='inbound' if '_in_' in name else 'outbound',expires_seconds=e.get('expires'),permanent=name.endswith('_perm')))
    return rows

def state_read():
    if not STATE.exists():return {'permanent':[], 'blocked':[]}
    with STATE.open() as f: raw=f.read(65537)
    if len(raw)>65536:raise ValueError('state too large')
    return json.loads(raw)

def commands(state,policy):
    lines=[f'flush set inet cyberlab {n}' for n in PERM+('internet_blocked',)]
    if len(state['permanent'])>128 or len(state['blocked'])>128:raise ValueError('state limit')
    for t in state['permanent']:
        a,b,p,port,_=validate(dict(t,action='close',minutes=1),policy)
        if not any(permits(x,a,b,p,port) for x in policy['allowed']) or policy.get('allow_permanent') is not True:continue
        name=('access_in_' if a.startswith('192.168.2.') else 'access_')+p+'_perm'
        lines.append(f'add element inet cyberlab {name} {{ {a} . {b} . {port} }}')
    for addr in state['blocked']:
        a=endpoint(addr,'192.168.50.0/24',{'192.168.50.1'})
        lines.append(f'add element inet cyberlab internet_blocked {{ {a} }}')
    return '\n'.join(lines)+'\n'

def persist(state,policy):
    cmd=commands(state,policy); old=state_read()
    fd,tmp=tempfile.mkstemp(dir=STATE.parent)
    try:
        with os.fdopen(fd,'w') as f:json.dump(state,f);f.flush();os.fsync(f.fileno())
        nft(cmd)
        try:os.replace(tmp,STATE)
        except OSError:
            nft(commands(old,policy));raise
        fd=os.open(STATE.parent,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def handle(v):
    if v.get("action") in ("gateway_status","gateway_enable","gateway_disable"):
        result=gateway.handle(v)
        if v["action"]!="gateway_status":print("gateway action:",v,flush=True)
        return result
    if v=={'action':'status'}:
        return {'ok':True,'rules':'\n'.join(nft(f'list set inet cyberlab {name}\n') for name in SETS)}
    if v=={'action':'overview'}:
        return {'ok':True,'version':'0.6.0.6','blocked':state_read()['blocked'],'permanent_enabled':policy_read().get('allow_permanent') is True,'allowed':policy_read()['allowed'],'active':active_rows(),'audit':list(AUDIT)}
    if v=={'action':'clear'}:
        nft(''.join(f'flush set inet cyberlab {name}\n' for name in SETS));return {'ok':True}
    if v.get('action') in ('block_internet','unblock_internet'):
        if set(v)!={'action','source'}:raise ValueError('invalid fields')
        a=endpoint(v['source'],'192.168.50.0/24',{'192.168.50.1'});policy=policy_read()
        if policy.get('allow_internet_control') is not True:raise ValueError('Internet control not approved by root')
        state=state_read(); blocked=set(state['blocked'])
        if v['action']=='block_internet':blocked.add(a)
        else:blocked.discard(a)
        state['blocked']=sorted(blocked);persist(state,policy);return {'ok':True}
    if v.get('action') in ('permanent','revoke_permanent'):
        policy=policy_read();a,b,p,port,_=validate(v,policy)
        if v['action']=='permanent' and policy.get('allow_permanent') is not True:raise ValueError('Permanent access not approved by root')
        t=dict(source=a,destination=b,protocol=p,port=port);state=state_read()
        state['permanent']=[x for x in state['permanent'] if x!=t]
        if v['action']=='permanent':state['permanent'].append(t)
        persist(state,policy);return {'ok':True}
    policy={'allowed':[]} if v.get('action')=='close' else policy_read()
    a,b,p,port,m=validate(v,policy)
    name=('access_in_' if a.startswith('192.168.2.') else 'access_')+p
    elem=f'{a} . {b} . {port}'
    if v['action']=='renew':
        # Atomic transaction: failure leaves the existing grant unchanged.
        nft(f'delete element inet cyberlab {name} {{ {elem} }}\nadd element inet cyberlab {name} {{ {elem} timeout {m}m }}\n')
    else:
        op='add' if v['action']=='open' else 'delete';suffix=f' timeout {m}m' if op=='add' else ''
        nft(f'{op} element inet cyberlab {name} {{ {elem}{suffix} }}\n')
    return {'ok':True,'action':v['action']}
def main():
    nft(commands(state_read(),policy_read()))
    try:gateway.restore()
    except Exception as e:print("gateway restore failed:",str(e),flush=True)
    uid=pwd.getpwnam('cyberlab-ml').pw_uid
    try:os.unlink(SOCKET)
    except FileNotFoundError:pass
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.bind(SOCKET);os.chmod(SOCKET,0o660);s.listen(4)
        while True:
            c,_=s.accept()
            with c:
                c.settimeout(2)
                try:
                    _,peer,_=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if peer!=uid:raise ValueError('peer denied')
                    with c.makefile('rb') as f: v=json.loads(f.readline(4097))
                    r=handle(v)
                    if v.get('action') in ('open','close','renew','clear','permanent','revoke_permanent','block_internet','unblock_internet'):
                        AUDIT.appendleft(dict(timestamp=int(time.time()),**v));print('access action:',v,flush=True)
                except Exception as e:r={'ok':False,'error':str(e) if isinstance(e,ValueError) else 'broker unavailable'}
                try:c.sendall(json.dumps(r).encode()+b'\n')
                except OSError:pass
if __name__=='__main__':main()
