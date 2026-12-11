from contextlib import closing
#!/usr/bin/env python3
"""Offline, bounded feature export for CyberLab v0.5.1 telemetry."""
import argparse,csv,json,hashlib,hmac,math,re,sqlite3,os,time,tempfile
from pathlib import Path
NAMES=['packets','ip_bytes','destinations','ports','dns_packets']
FEATURES=['tx_packets','tx_bytes','destinations','ports','dns_packets','rx_packets','rx_bytes','tx_packets_per_sec','rx_packets_per_sec','tx_bytes_per_sec','rx_bytes_per_sec','dns_packet_fraction','tx_bytes_per_packet','rx_bytes_per_packet']
FIELDS=['timestamp','device_id','window_seconds','state','samples']+FEATURES+['heuristic_risk','label']
def number(x):
    if type(x) not in (int,float) or not math.isfinite(x) or x<0 or x>2**53: raise ValueError('invalid number')
    return x
def transform(v,key):
    if not isinstance(v,dict) or v.get('metric_names')!=NAMES: raise ValueError('schema')
    mac=v['mac']; ts=v['timestamp']; w=number(v['window_seconds']); state=v['state']
    if not isinstance(mac,str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',mac): raise ValueError('mac')
    if type(ts)!=int or ts<=0 or not 60<=w<=65 or state not in ('learning','monitoring','inbound_only'): raise ValueError('window')
    p,b,d,o,q=map(number,v['metrics']); rp=number(v['inbound_packets']); rb=number(v['inbound_bytes']); n=number(v['samples']); risk=number(v['risk_score'])
    if any(int(x)!=x for x in (p,b,d,o,q,rp,rb,n,risk)) or q>p or d>min(p,256) or o>min(p,256) or risk>100 or (not p and not rp): raise ValueError('counts')
    vals=[p,b,d,o,q,rp,rb,p/w,rp/w,b/w,rb/w,q/p if p else 0,b/p if p else 0,rb/rp if rp else 0]
    return dict(zip(FIELDS,[ts,hmac.new(key,mac.lower().encode(),hashlib.sha256).hexdigest()[:32],w,state,n,*vals,risk,'unknown']))
def records(a,start,end):
    if a.db:
        with closing(sqlite3.connect(Path(a.db).resolve().as_uri()+'?mode=ro',uri=True,timeout=3)) as c, c:
            c.execute('PRAGMA query_only=ON')
            yield from (body for body, in c.execute("SELECT body FROM events WHERE source='behavior' AND ts BETWEEN ? AND ? ORDER BY ts,body LIMIT ?",(start,end,a.max_rows+1)))
    else:
        with open(a.logs,'rb') as f:
            while line:=f.readline(65537):
                if len(line)>65536: raise ValueError('oversized JSONL record')
                if not line.endswith(b'\n'): break
                yield line

def main():
    p=argparse.ArgumentParser(description=__doc__); g=p.add_mutually_exclusive_group(required=True);g.add_argument('--db');g.add_argument('--logs');p.add_argument('--key',required=True);p.add_argument('--out',required=True);p.add_argument('--hours',type=int,default=24);p.add_argument('--max-rows',type=int,default=100000);a=p.parse_args()
    if not 1<=a.hours<=168 or not 1<=a.max_rows<=100000: p.error('hours 1..168, max-rows 1..100000')
    key=Path(a.key).read_bytes();
    if len(key)!=32: p.error('key must contain 32 random bytes')
    end=int(time.time());start=end-a.hours*3600; rows={}; rejected=duplicates=conflicts=0; blocked=set()
    for i,raw in enumerate(records(a,start,end)):
        if i>=a.max_rows: raise SystemExit('Input limit reached; narrow time range or use SQLite')
        try:
            v=json.loads(raw); r=transform(v,key)
            if not start<=r['timestamp']<=end: continue
        except (ValueError,TypeError,KeyError,OverflowError): rejected+=1;continue
        k=(r['timestamp'],r['device_id'])
        if k in blocked: continue
        if k in rows:
            if rows[k]==r: duplicates+=1
            else: conflicts+=1;blocked.add(k);del rows[k]
        else: rows[k]=r
    if not rows: raise SystemExit(f'No valid rows; rejected={rejected}. Check behavior telemetry.')
    out=Path(a.out);out.mkdir(mode=0o700,parents=False,exist_ok=False)
    ordered=[rows[k] for k in sorted(rows)]
    with (out/'features.csv').open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(ordered)
    with (out/'features.jsonl').open('x') as f:
        for r in ordered: f.write(json.dumps(r,allow_nan=False)+'\n')
    manifest={'schema':'cyberlab.behavior.v1','rows':len(rows),'rejected':rejected,'duplicates':duplicates,'conflicts':conflicts,'start':start,'end':end,'features':FEATURES,'labels':'unknown; manual review required','sha256':{n:hashlib.sha256((out/n).read_bytes()).hexdigest() for n in ('features.csv','features.jsonl')}}
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print(json.dumps(manifest,indent=2))
if __name__=='__main__':
    os.umask(0o077);main()
