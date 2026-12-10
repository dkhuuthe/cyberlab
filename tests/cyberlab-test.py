#!/usr/bin/env python3
"""Read-only CyberLab v0.4.2 smoke/regression checks; Python standard library."""
import argparse, json, pathlib, subprocess, time, urllib.request, urllib.error, shutil, sqlite3, sys, os, re
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--port',type=int,default=18080); p.add_argument('--logs',default='/var/log/rust-ids'); p.add_argument('--db',default='/var/lib/cyberlab-dashboard/history.sqlite'); p.add_argument('--resolver-port',type=int,default=15353); p.add_argument('--dns',action='store_true',help='Send two ordinary DNS queries to local resolver'); p.add_argument('--workspace',type=pathlib.Path); p.add_argument('--k3s',action='store_true'); p.add_argument('--report',default='cyberlab-test-report.json'); p.add_argument('--expect-rule',type=int,action='append',default=[]); p.add_argument('--since',type=int,default=300); p.add_argument("--allow-offline-node",action="append",default=[]); a=p.parse_args()
results=[]
def record(name,status,detail=''):
    results.append(dict(test=name,status=status,detail=str(detail))); print(f'[{status:4}] {name}: {detail}',flush=True)
def check(name,fn):
    try:
        status,detail=fn(); record(name,status,detail)
    except Exception as e: record(name,'FAIL',f'{type(e).__name__}: {e}')
def cmd(*args,timeout=10,cwd=None):
    return subprocess.run(args,capture_output=True,text=True,timeout=timeout,cwd=cwd)
def outcome(ok,detail): return ('PASS' if ok else 'FAIL',detail)
def get(path,headers=None):
    req=urllib.request.Request(f'http://127.0.0.1:{a.port}'+path,headers=headers or {})
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=8)
def api(path):
    with get(path) as r: return json.load(r)
def service(name):
    r=cmd('systemctl','is-active',name); return outcome(r.stdout.strip()=='active',r.stdout.strip() or r.stderr.strip())
for s in ('rust-ids','cyberlab-dashboard','hostapd','dnsmasq','cyberlab-firewall'): check(s,lambda s=s:service(s))
check('IPv4 forwarding',lambda:outcome(pathlib.Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1','expected 1'))
def resources():
    m=dict((x.split(':')[0],x.split(':')[1].strip()) for x in pathlib.Path('/proc/meminfo').read_text().splitlines() if ':' in x); free=shutil.disk_usage(a.logs if pathlib.Path(a.logs).exists() else '/').free//1048576
    return ('WARN' if free<256 else 'PASS',f"MemAvailable={m.get('MemAvailable')}; disk free={free} MiB; load={os.getloadavg()}")
check('Host resources',resources)
def firewall():
    if not shutil.which('nft'): return 'SKIP','nft missing'
    r=cmd('nft','list','table','inet','cyberlab'); return ('PASS','table exists; isolation not proven') if r.returncode==0 else ('WARN',r.stderr.strip())
check('Firewall table',firewall)
def listener():
    r=cmd('ss','-H','-ltn',f'sport = :{a.port}'); lines=r.stdout.splitlines(); addresses=[x.split()[3] for x in lines if len(x.split())>=5]; return outcome(r.returncode==0 and bool(addresses) and all(x==f'127.0.0.1:{a.port}' for x in addresses),str(addresses))
check('Dashboard loopback listener',listener)
def home():
    with get('/') as r: return outcome(r.status==200 and 'text/html' in r.headers.get('Content-Type',''),r.headers.get('Content-Type'))
check('Dashboard HTML',home)
snapshot={}
def snap():
    global snapshot
    snapshot=api('/api/snapshot'); return outcome(isinstance(snapshot.get('data'),dict) and isinstance(snapshot.get('status'),dict) and abs(time.time()-snapshot['timestamp'])<15,'snapshot schema and freshness')
check('REST snapshot',snap)
check('History collector',lambda:outcome(snapshot.get('history_status')=='ok',snapshot.get('history_status')))
def capture():
    rows=snapshot.get('data',{}).get('capture_stats',[])
    if not rows:return 'FAIL','no capture records'
    x=rows[0]; age=time.time()-x['timestamp']; detail={k:x.get(k) for k in ('backend','packets','kernel_drops','freeze_count','truncated_skipped','rss_kib','cpu_percent')}; detail['age_s']=round(age,1)
    if not -5<=age<=35 or x.get('kernel_stats_ok') is not True or x.get('backend') not in ('ring','recv'):return 'FAIL',detail
    return ('WARN' if any(x.get(k,0)>0 for k in ('kernel_drops','freeze_count','truncated_skipped')) or x['backend']!='ring' else 'PASS',detail)
check('Capture health',capture)
def sse():
    with get('/api/events') as r:
        if 'text/event-stream' not in r.headers.get('Content-Type',''):return 'FAIL','wrong content type'
        for _ in range(10):
            line=r.readline(16*1024*1024)
            if line.startswith(b'data:'):return outcome(isinstance(json.loads(line[5:]).get('data'),dict),'received SSE snapshot')
        return 'FAIL','no SSE data'
check('SSE',sse)
def reject(path,headers,code):
    try:
        with get(path,headers):return 'FAIL','request accepted'
    except urllib.error.HTTPError as e:return outcome(e.code==code,f'HTTP {e.code}')
check('Host validation',lambda:reject('/api/snapshot',{'Host':'invalid.test'},403))
check('Origin validation',lambda:reject('/api/snapshot',{'Origin':'http://invalid.test'},403))
check('History invalid source',lambda:reject('/api/history?source=invalid&hours=1',{},400))
for source in ('capture_stats','alerts'):
    def history(source=source):
        x=api(f'/api/history?source={source}&hours=24'); rows=x.get('data'); return outcome(isinstance(rows,list) and (source!='capture_stats' or bool(rows)),f'{len(rows) if isinstance(rows,list) else "invalid"} records')
    check('History '+source,history)
def db():
    path=pathlib.Path(a.db)
    if not path.exists():return 'WARN','database not visible'
    if not os.access(path,os.R_OK):return 'SKIP','database permission'
    with sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=3) as c:
        c.execute('PRAGMA query_only=ON'); x=c.execute('PRAGMA quick_check(1)').fetchone()[0]; return outcome(x=='ok',x)
check('SQLite quick_check',db)
for rid in a.expect_rule:
    def rule(rid=rid):
        rows=snapshot.get('data',{}).get('alerts',[]); matches=[x for x in rows if x.get('type')=='SIGNATURE_MATCH' and x.get('rule_id')==rid and 0<=time.time()-x.get('timestamp',0)<=a.since]; return outcome(bool(matches),f'{len(matches)} recent matches; not causal proof')
    check(f'Signature {rid}',rule)
if not a.expect_rule:record('Signature evidence','SKIP','use --expect-rule after generating lab traffic')
if a.dns:
    for tcp in (False,True):
        def dns(tcp=tcp):
            if not shutil.which('dig'):return 'SKIP','dig missing'
            r=cmd('dig','@127.0.0.1','-p',str(a.resolver_port),'example.net','A','+time=3','+tries=1', '+tcp' if tcp else '+notcp'); m=re.search(r'status: (\w+)',r.stdout); status=m.group(1) if m else 'no response'; return outcome(r.returncode==0 and status=='NOERROR' and bool(re.search(r'\sIN\s+A\s+\d+\.\d+\.\d+\.\d+',r.stdout)),status)
        check('Resolver '+('TCP' if tcp else 'UDP'),dns)
else:record('Resolver queries','SKIP','enable --dns')
if a.k3s:
    def nodes():
        r=cmd('k3s','kubectl','get','nodes','-o','json',timeout=20)
        if r.returncode:return 'FAIL',r.stderr.strip()
        items=json.loads(r.stdout)['items']; bad=[n['metadata']['name'] for n in items if not any(c['type']=='Ready' and c['status']=='True' for c in n['status']['conditions'])];unexpected=[n for n in bad if n not in a.allow_offline_node]; return outcome(bool(items) and not unexpected,f'{len(items)} nodes; not ready: {bad}; unexpected: {unexpected}')
    check('K3s nodes',nodes)
else:record('K3s nodes','SKIP','enable --k3s')
if a.workspace:
    for action in ('check','test'):
        def build(action=action):
            r=cmd('cargo',action,'--workspace','--all-features','-j','1',cwd=a.workspace,timeout=1800);return outcome(r.returncode==0,(r.stderr+'\n'+r.stdout)[-2000:])
        check('Cargo '+action,build)
else:record('Cargo regression','SKIP','enable --workspace PATH')
counts={s:sum(r['status']==s for r in results) for s in ('PASS','FAIL','WARN','SKIP')}; print(counts)
with open(a.report,'x',encoding='utf-8') as f:json.dump({'timestamp':int(time.time()),'summary':counts,'results':results},f,indent=2,ensure_ascii=False)
sys.exit(1 if counts['FAIL'] else 0)
