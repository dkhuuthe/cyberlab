"""Unprivileged dashboard adapter; no firewall capability."""
import socket,json,ipaddress,re,hmac,hashlib
from pathlib import Path
SOCKET='/run/cyberlab-access/control.sock'
def request(v):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(22);s.connect(SOCKET);s.sendall(json.dumps(v).encode()+b'\n')
        with s.makefile('rb') as f:r=json.loads(f.readline(262145))
    return r

def names(snapshot, nodes, key, aliases=Path('/etc/cyberlab/host-aliases.json')):
    def valid(s):return isinstance(s,str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',s))
    try:
        with aliases.open() as f: manual=json.loads(f.read(65536))
        if not isinstance(manual,dict):manual={}
    except (OSError,ValueError):manual={}
    now=snapshot.get('timestamp'); candidates={}
    for r in snapshot.get('data',{}).get('profiles',[])[:120]:
        if not isinstance(r,dict):continue
        mac=r.get('mac'); host=r.get('hostname'); addr=r.get('last_ack_ip'); ack=r.get('ack_timestamp'); lease=r.get('lease_seconds'); ts=r.get('snapshot_timestamp')
        if not isinstance(mac,str) or not valid(host) or not isinstance(addr,str) or not all(type(x) is int for x in (now,ack,lease,ts)) or not 0<=now-ts<=90 or not 0<=now-ack<lease:continue
        ident=hmac.new(key,mac.lower().encode(),hashlib.sha256).hexdigest()[:32]
        candidates.setdefault((addr,ident),set()).add(host)
    for n in nodes:
        addr=n['ip']; v=manual.get(addr); c=candidates.get((addr,n.get('device_id')),set())
        n['hostname']=v if valid(v) else next(iter(c)) if len(c)==1 else None
        n['hostname_source']='manual' if valid(v) else 'dhcp_unverified' if len(c)==1 else 'unknown'
    return nodes
