import json,socket,subprocess,re
from pathlib import Path
ROOT=Path('/var/lib/cyberlab-packet')
def control(v):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3);s.connect('/run/cyberlab-packet/control.sock');s.sendall(json.dumps(v).encode()+b'\n');r=json.loads(s.makefile('rb').readline(65537))
    if 'error' in r:raise ValueError(r['error'])
    return r
def path(s):
    if not re.fullmatch('[0-9a-f]{32}',s):raise ValueError('invalid session')
    p=ROOT/s/'capture.pcap'
    if not p.is_file() or p.is_symlink() or p.stat().st_size>32*1024*1024:raise ValueError('capture unavailable')
    return p
def inspect(s,offset,detail=False):
    if not 0<=offset<=2100000:raise ValueError('invalid offset')
    p=path(s);v=json.loads(subprocess.check_output(['/usr/local/bin/rust-packet','inspect',str(p),str(offset),'detail' if detail else 'list'],timeout=5))
    try:v['capture_stats']=json.loads((p.parent/'stats.json').read_text())
    except (OSError,ValueError):v['capture_stats']=None
    return v

def streams(s,stream_id=0):
    if not 0<=stream_id<=256:raise ValueError('invalid stream id')
    status=control({'action':'status'})
    if not any(x['id']==s and x['state']=='done' for x in status['sessions']):raise ValueError('completed capture required')
    p=path(s)
    return json.loads(subprocess.check_output(['/usr/local/bin/rust-stream',str(p),str(stream_id)],timeout=8))

def dpi(s):
    status=control({'action':'status'})
    if not any(x['id']==s and x['state']=='done' for x in status['sessions']):raise ValueError('completed capture required')
    return json.loads(subprocess.check_output(['/usr/local/bin/rust-dpi',str(path(s))],timeout=15))

def files(s):
    p=path(s)
    status=control({'action':'status'})
    if not any(x['id']==s and x['state']=='done' for x in status['sessions']):raise ValueError('completed capture required')
    return json.loads(subprocess.check_output(['/usr/local/bin/rust-file-intel',str(p)],timeout=15))
