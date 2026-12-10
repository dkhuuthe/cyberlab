#!/usr/bin/env python3
import contextlib, argparse, json, os, shutil, sqlite3, stat, time, subprocess, fcntl
from pathlib import Path
ROOTS={'ids':Path('/var/log/rust-ids'),'dashboard':Path('/var/lib/cyberlab-dashboard'),'ml':Path('/var/lib/cyberlab-ml'),'packet':Path('/var/lib/cyberlab-packet'),'admin':Path('/var/lib/cyberlab-admin'),'access':Path('/var/lib/cyberlab-access')}
SOURCES='devices profiles dhcp tls tls_stats dns dns_stats dns_answers domain_connections icmpv6 ipv6_devices behavior capture_stats alerts rule_stats flows'.split()
BRIDGE={'behavior','alerts','tls'}
STATE=Path('/var/lib/cyberlab-storage')
def level(p): return 'critical' if p>=90 else 'warning' if p>=80 else 'ok'
def inventory(root):
    total=0; count=0; groups={}; errors=[]
    def err(e): errors.append(str(e))
    for base,dirs,files in os.walk(root,followlinks=False,onerror=err):
        for name in files:
            p=Path(base)/name
            try:
                s=p.lstat()
                if not stat.S_ISREG(s.st_mode): continue
                count+=1; total+=s.st_size
                k='sqlite' if '.sqlite' in name else 'jsonl' if '.jsonl' in name else 'pcap' if name.endswith('.pcap') else 'other'
                groups[k]=groups.get(k,0)+s.st_size
            except OSError as e: err(e)
    return dict(bytes=total,files=count,groups=groups,errors=errors,exists=root.is_dir())
def db_metrics(p):
    try:
        with contextlib.closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
            c.execute('PRAGMA query_only=ON')
            v={k:c.execute('PRAGMA '+k).fetchone()[0] for k in ('page_count','page_size','freelist_count')}
        v['used_bytes']=(v['page_count']-v['freelist_count'])*v['page_size']; v['wal_bytes']=Path(str(p)+'-wal').stat().st_size if Path(str(p)+'-wal').exists() else 0
        return v
    except (OSError,sqlite3.Error) as e: return {'error':str(e)}
def report():
    roots={k:inventory(p) for k,p in ROOTS.items()}; disks={}; databases={}
    for k,p in ROOTS.items():
        if not p.is_dir(): continue
        s=os.statvfs(p); used=100*(1-s.f_bavail/max(1,s.f_blocks)); inode=100*(1-s.f_favail/max(1,s.f_files)) if s.f_files else 0
        disks[k]={'free_bytes':s.f_bavail*s.f_frsize,'used_percent':round(used,2),'inode_percent':round(inode,2),'status':level(max(used,inode))}
        for db in p.glob('*.sqlite'):
            if db.is_file() and not db.is_symlink(): databases[str(db)]=db_metrics(db)
    logs={s:(ROOTS['ids']/(s+'.jsonl')).stat().st_size for s in SOURCES if (ROOTS['ids']/(s+'.jsonl')).is_file()}
    return {'version':'0.6.5.1.2.3','timestamp':int(time.time()),'roots':roots,'disks':disks,'databases':databases,'logs':logs,'rotation_candidates':[s for s,n in logs.items() if n>=64*1024**2]}
def drained(db,source,st):
    with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
        row=c.execute('SELECT dev,ino,pos FROM cursors WHERE source=?',(source,)).fetchone()
    return row==(st.st_dev,st.st_ino,st.st_size)
def ctl(*args): subprocess.run(['systemctl',*args],check=True,timeout=60)
def active(s): return subprocess.check_output(['systemctl','show','-p','ActiveState','--value',s],text=True,timeout=10).strip()
def rotate():
    # Explicit maintenance only. Never copytruncate or delete archives.
    if active('cyberlab-radio-recovery.timer')!='inactive' or active('cyberlab-radio-recovery.service')!='inactive': raise RuntimeError('Stop recovery timer and wait for recovery service to become inactive')
    if active('rust-ids.service')!='active': raise RuntimeError('IDS must be active before rotation')
    if any(active(s)!='active' for s in ('cyberlab-dashboard.service','cyberlab-ml.service')): raise RuntimeError('Collectors must be active')
    root=ROOTS['ids']; archive=root/'archive'; archive.mkdir(mode=0o700,exist_ok=True)
    if archive.is_symlink() or archive.stat().st_uid!=0 or archive.stat().st_mode & 0o077: raise RuntimeError('Unsafe archive directory')
    ctl('stop','rust-ids.service')
    try:
        if active('rust-ids.service')!='inactive': raise RuntimeError('IDS not stopped')
        for source in SOURCES:
            p=root/(source+'.jsonl')
            if not p.exists(): continue
            st=p.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size<64*1024**2: continue
            checks=[ROOTS['dashboard']/'history.sqlite']+([ROOTS['ml']/'telemetry.sqlite'] if source in BRIDGE else [])
            if not all(drained(db,source,st) for db in checks): print('SKIP backlog:',source); continue
            # Create replacement with inherited ACL via cp --attributes-only, then atomic rename old file.
            dest=archive/(source+'.'+str(time.time_ns())+'.jsonl'); tmp=root/('.storage-'+source+'-'+str(time.time_ns()))
            subprocess.run(['cp','--attributes-only','--preserve=all','--',str(p),str(tmp)],check=True)
            try:
                if tmp.stat().st_size!=0 or (p.stat().st_ino,p.stat().st_size,p.stat().st_mtime_ns)!=(st.st_ino,st.st_size,st.st_mtime_ns): raise RuntimeError('File changed during rotation')
                os.rename(p,dest)
                try: os.rename(tmp,p)
                except BaseException: os.rename(dest,p); raise
                print('ROTATED',dest)
            finally: tmp.unlink(missing_ok=True)
    finally: ctl('start','rust-ids.service')
def main():
    a=argparse.ArgumentParser(); a.add_argument('action',choices=['report','collect','rotate']); a.add_argument('--maintenance-confirmed',action='store_true'); args=a.parse_args()
    if args.action=='report': print(json.dumps(report(),indent=2)); return
    if os.geteuid()!=0: raise SystemExit('root required')
    STATE.mkdir(mode=0o700,exist_ok=True)
    with (STATE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.action=='rotate':
            if not args.maintenance_confirmed: raise SystemExit('maintenance confirmation required')
            rotate(); return
        r=report(); p=STATE/'report.tmp'; p.write_text(json.dumps(r,indent=2)); os.chmod(p,0o600); p.replace(STATE/'report.json')
        print(json.dumps({'disks':r['disks'],'rotation_candidates':r['rotation_candidates']}))
if __name__=='__main__': main()
