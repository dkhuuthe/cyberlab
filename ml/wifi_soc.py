"""Read-only WiFi snapshot and bounded local history."""
import json, time, sqlite3, re, math, hmac, hashlib
from pathlib import Path
from contextlib import closing
SOURCE=Path('/var/lib/cyberlab-wifi/snapshot.json')
MAC=re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}')
FIELDS=('signal_dbm','signal_avg_dbm','tx_mbps','rx_mbps','tx_bytes','rx_bytes','tx_packets','rx_packets','tx_retries','tx_failed','connected_seconds','inactive_ms')
def read(path=SOURCE,now=None):
    now=int(time.time()) if now is None else now
    try:
        with path.open('rb') as f: raw=f.read(262145)
        if len(raw)>262144: raise ValueError()
        d=json.loads(raw); ts=d['timestamp']; status=d['status']
        if type(ts)!=int or not isinstance(status,str): raise ValueError()
        if not -5<=now-ts<=60:return {'status':'stale','timestamp':ts,'stations':[]}
        out={'timestamp':ts,'status':status[:64],'stations':[]}
        for k in ('interface','mode','ssid','channel_info','txpower'):
            if isinstance(d.get(k),str):out[k]=d[k][:128]
        speed=d.get('usb_speed_mbps');out['usb_speed_mbps']=speed if type(speed) in (int,float) and 0<=speed<=100000 else None
        for k in ('frequency_mhz','noise_dbm','channel_time_ms','channel_busy_ms','channel_rx_ms','channel_tx_ms'):
            v=d.get(k);out[k]=v if type(v)==int and (-150 if k=='noise_dbm' else 0)<=v<=(0 if k=='noise_dbm' else 2**64-1) else None
        for k in ('backend','survey_status'):
            if isinstance(d.get(k),str):out[k]=d[k][:64]
        if status!='ok':return out
        if out.get('interface')!='wlan0' or out.get('mode')!='AP':raise ValueError()
        rows=d['stations']; seen=set()
        if not isinstance(rows,list) or len(rows)>256 or d.get('station_count')!=len(rows):raise ValueError()
        for r in rows:
            m=r['mac'].lower()
            if not MAC.fullmatch(m) or m in seen:raise ValueError()
            seen.add(m); row={'mac':m}
            for k in FIELDS:
                v=r.get(k);lo=-150 if k.endswith('dbm') else 0;hi=0 if k.endswith('dbm') else 2**64-1
                row[k]=v if type(v) in (int,float) and lo<=v<=hi else None
            s=row['signal_dbm'];row['signal_health']='unknown' if s is None else 'weak' if s<=-80 else 'fair' if s<=-70 else 'good'
            out['stations'].append(row)
        out['station_count']=len(rows);return out
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return {'status':'unavailable','stations':[]}
def enrich(d,labels,key):
    for r in d['stations']:
        ident=hmac.new(key,r['mac'].encode(),hashlib.sha256).hexdigest()[:32];r['device_id']=ident
        label=labels.get(ident,{})
        for k in ('hostname','ip','hostname_source','identity_as_of'):r[k]=label.get(k)
    return d
class Store:
    def __init__(self,root):self.path=root/'wifi-history.sqlite'
    def connect(self):
        c=sqlite3.connect(self.path,timeout=2);c.execute('PRAGMA max_page_count=16384');c.execute('CREATE TABLE IF NOT EXISTS samples(ts INTEGER PRIMARY KEY, body TEXT NOT NULL)');return c
    def tick(self,d=None,now=None):
        now=int(time.time()) if now is None else now;d=read(now=now) if d is None else d
        if d['status'] in ('stale','unavailable'):return
        with closing(self.connect()) as c,c:
            c.execute('DELETE FROM samples WHERE ts<?',(now-7*86400,))
            c.execute('DELETE FROM samples WHERE ts IN (SELECT ts FROM samples ORDER BY ts DESC LIMIT -1 OFFSET 9999)')
            c.execute('INSERT OR IGNORE INTO samples VALUES(?,?)',(d['timestamp'],json.dumps(d,allow_nan=False)))
    def history(self,hours,mac=''):
        if not 1<=hours<=168 or (mac and not MAC.fullmatch(mac)):raise ValueError('invalid hours or MAC')
        with closing(self.connect()) as c:
            rows=c.execute('SELECT body FROM samples WHERE ts>=? ORDER BY ts DESC LIMIT 1000',(int(time.time())-hours*3600,)).fetchall()
        out=[]
        for (body,) in reversed(rows):
            d=json.loads(body); stations=d['stations'];r=next((x for x in stations if x['mac']==mac),None) if mac else None
            out.append({'timestamp':d['timestamp'],'status':d['status'],'station_count':d.get('station_count'),'signal_dbm':r.get('signal_dbm') if r else None,'tx_mbps':r.get('tx_mbps') if r else None,'rx_mbps':r.get('rx_mbps') if r else None,'tx_bytes':r.get('tx_bytes') if r else None,'rx_bytes':r.get('rx_bytes') if r else None})
        return {'rows':out,'limit':1000,'limited':len(rows)==1000}
    def run(self):
        while True:
            try:self.tick()
            except (sqlite3.Error,OSError,ValueError) as e:print('wifi history:',type(e).__name__,flush=True)
            time.sleep(15)

# Preserve existing schema and API; derive observations from adjacent samples.
COUNTERS=('tx_bytes','rx_bytes','tx_retries','tx_failed','tx_packets')
def derive(samples,mac=''):
    rows=[]; events=[]; previous=None
    for d in samples:
        t=d['timestamp']; good=d['status']=='ok'; current={r['mac']:r for r in d['stations']} if good else {}
        old={r['mac']:r for r in previous['stations']} if previous and previous['status']=='ok' else {}
        dt=t-previous['timestamp'] if previous else 0
        adjacent=0<dt<=60
        def event(kind,m=None):
            if not mac or m is None or m==mac:events.append({'timestamp':t,'type':kind,'mac':m})
        if previous and adjacent:
            if d['status']!=previous['status']:event('AP_STATUS_'+d['status'])
            if d.get('usb_speed_mbps')!=previous.get('usb_speed_mbps') and d.get('usb_speed_mbps') is not None and previous.get('usb_speed_mbps') is not None:event('USB_SPEED_CHANGED')
            if good and previous['status']=='ok':
                for m in sorted(current.keys()-old.keys()):event('STATION_OBSERVED',m)
                for m in sorted(old.keys()-current.keys()):event('STATION_NOT_OBSERVED',m)
        r=current.get(mac,{}); p=old.get(mac,{})
        row={'timestamp':t,'status':d['status'],'station_count':d.get('station_count')}
        for k in FIELDS:row[k]=r.get(k)
        row['noise_dbm']=d.get('noise_dbm');row['channel_utilization']=None
        if adjacent and good and previous['status']=='ok' and d.get('frequency_mhz') is not None and d.get('frequency_mhz')==previous.get('frequency_mhz') and d.get('survey_status')==previous.get('survey_status')=='ok':
            a,b,c,e=(d.get('channel_time_ms'),previous.get('channel_time_ms'),d.get('channel_busy_ms'),previous.get('channel_busy_ms'))
            if all(type(x)==int for x in (a,b,c,e)) and 0<c-e<=a-b:row['channel_utilization']=100*(c-e)/(a-b)
            elif all(type(x)==int for x in (a,b,c,e)) and a>b and c==e:row['channel_utilization']=0.0
        for k in ('tx_throughput','rx_throughput','retry_per_sec','failed_per_sec'):row[k]=None
        if adjacent and r and p:
            a,b=r.get('connected_seconds'),p.get('connected_seconds')
            continuous=a is not None and b is not None and a>=b and abs((a-b)-dt)<=5
            if not continuous and a is not None and b is not None and a<b:event('STATION_SESSION_RESET',mac)
            if continuous:
                for k,out,scale in [('tx_bytes','tx_throughput',8/1e6),('rx_bytes','rx_throughput',8/1e6),('tx_retries','retry_per_sec',1),('tx_failed','failed_per_sec',1)]:
                    x,y=r.get(k),p.get(k)
                    if x is not None and y is not None and x>=y:row[out]=(x-y)*scale/dt
                x,y=r.get('signal_dbm'),p.get('signal_dbm')
                if x is not None and y is not None and x<=-70 and y>-70:event('SIGNAL_DEGRADED',mac)
                if row['retry_per_sec'] is not None and row['retry_per_sec']>=20:event('RETRY_BURST',mac)
        rows.append(row);previous=d
    return rows,events[-500:]

def advanced_history(self,hours,mac=''):
    if not 1<=hours<=168 or (mac and not MAC.fullmatch(mac)):raise ValueError('invalid hours or MAC')
    with closing(self.connect()) as c:
        raw=c.execute('SELECT body FROM samples WHERE ts>=? ORDER BY ts DESC LIMIT 1000',(int(time.time())-hours*3600,)).fetchall()
    samples=[json.loads(x[0]) for x in reversed(raw)]
    rows,events=derive(samples,mac)
    return {'rows':rows,'events':events,'limit':1000,'limited':len(raw)==1000,'stations':sorted({r['mac'] for d in samples for r in d['stations']})}
Store.history=advanced_history
