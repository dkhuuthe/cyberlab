"""Local control only; packet parsing and capture are native Rust."""
import ipaddress,json,os,pwd,re,socket,struct,subprocess,time,uuid,shutil
from pathlib import Path
ROOT=Path('/var/lib/cyberlab-packet'); SOCK='/run/cyberlab-packet/control.sock'; BIN='/usr/local/bin/rust-packet'
proc=None; active=None

def session(s):
    if not isinstance(s,str) or not re.fullmatch('[0-9a-f]{32}',s):raise ValueError('invalid session')
    p=ROOT/s
    if not p.is_dir() or p.is_symlink():raise ValueError('unknown session')
    return p

def validate(v):
    host=ipaddress.IPv4Address(v['host']); o=host.packed
    if o[:3]!=bytes([192,168,50]) or not 2<=o[3]<=254:raise ValueError('lab host required')
    d,p,proto,snap=(v[k] for k in ('duration','port','protocol','snaplen'))
    if any(type(x) is not int for x in (d,p,proto,snap)) or not 1<=d<=300 or not 0<=p<=65535 or proto not in (0,6,17,1) or snap not in (128,256,512,1500,2048,4096) or (p and proto==1):raise ValueError('invalid capture limits')
    return [str(host),str(d),str(p),str(proto),str(snap)]

def reap():
    global proc,active
    if proc is not None and proc.poll() is not None:
        print('capture finished',active,proc.returncode,flush=True); (ROOT/active/'result').write_text(str(proc.returncode));proc=None;active=None

def request(v):
    global proc,active
    reap(); action=v.get('action')
    if action=='start':
        args=validate(v)
        if proc is not None:raise ValueError('capture running')
        dirs=[p for p in ROOT.iterdir() if p.is_dir() and re.fullmatch('[0-9a-f]{32}',p.name)]
        if len(dirs)>=16:raise ValueError('storage limit: delete an old session')
        if shutil.disk_usage(ROOT).free<64*1024*1024:raise ValueError('low disk space')
        sid=uuid.uuid4().hex;p=ROOT/sid;p.mkdir(mode=0o750);(p/'config.json').write_text(json.dumps({'host':args[0],'duration':int(args[1]),'port':int(args[2]),'protocol':int(args[3]),'snaplen':int(args[4]),'started':int(time.time())}));proc=subprocess.Popen([BIN,'capture',*args,str(p)],stdin=subprocess.DEVNULL);active=sid;print('capture started',sid,flush=True);return {'id':sid}
    if action=='status':
        rows=[]
        for p in sorted(ROOT.iterdir(),key=lambda x:x.stat().st_mtime,reverse=True):
            if not p.is_dir() or not re.fullmatch('[0-9a-f]{32}',p.name):continue
            try:
                cfg=json.loads((p/'config.json').read_text());result=(p/'result').read_text() if (p/'result').exists() else None
                rows.append(dict(cfg,id=p.name,state='running' if p.name==active else 'done' if result=='0' else 'failed/interrupted',bytes=(p/'capture.pcap').stat().st_size if (p/'capture.pcap').exists() else 0))
            except OSError:continue
        return {'active':active,'sessions':rows}
    p=session(v.get('id'))
    if action=='stop':
        if p.name!=active:raise ValueError('not running')
        (p/'stop').touch();print('capture stop requested',p.name,flush=True);return {'ok':True}
    if action=='delete':
        if p.name==active:raise ValueError('stop capture first')
        shutil.rmtree(p);print('capture deleted',p.name,flush=True);return {'ok':True}
    raise ValueError('invalid action')

def main():
    uid=pwd.getpwnam('cyberlab-ml').pw_uid
    try:os.unlink(SOCK)
    except FileNotFoundError:pass
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(SOCK);os.chmod(SOCK,0o660);s.listen(4);s.settimeout(1)
        while True:
            reap()
            try:c,_=s.accept()
            except TimeoutError:continue
            with c:
                c.settimeout(2)
                try:
                    if struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=uid:continue
                    raw=c.makefile('rb').readline(4097)
                    if len(raw)>4096:raise ValueError('request too large')
                    v=json.loads(raw)
                    if not isinstance(v,dict):raise ValueError('object required')
                    out=request(v)
                except (ValueError,KeyError,TypeError,OSError) as e:out={'error':str(e)[:200]}
                try:c.sendall(json.dumps(out).encode()+b'\n')
                except OSError:pass
if __name__=='__main__':main()
