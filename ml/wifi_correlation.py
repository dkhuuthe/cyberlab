"""Read-only bounded baseline context; no security score changes."""
import math,sqlite3,re
from contextlib import closing
METRICS={'signal_dbm':(10,-1),'retry_per_sec':(10,1),'failed_per_sec':(.5,1),'utilization':(20,1)}
def correlate(b,root):
    now=b['timestamp']; out={'status':'ok','window_seconds':900,'devices':{},'channel':{},'events':[]}
    targets={d['device_id']:d for d in b['devices'] if re.fullmatch('[0-9a-f]{32}',d['device_id'])}
    f=b['channel'].get('frequency_mhz'); ap='ap:'+str(int(f)) if type(f) in (int,float) and math.isfinite(f) else None
    if ap:targets[ap]=b['channel']
    try:
        with closing(sqlite3.connect((root/'wifi-baseline.sqlite').resolve().as_uri()+'?mode=ro',uri=True,timeout=1)) as c:
            for i,d in targets.items():
                dest=out['channel'] if i==ap else out['devices'].setdefault(i,{})
                for k,n,mean,var,t in c.execute('SELECT metric,n,mean,var,ts FROM baseline WHERE device=? AND ts BETWEEN ? AND ?',(i,now-86400,now)):
                    if k not in METRICS or not all(type(x) in (int,float) and math.isfinite(x) for x in (n,mean,var,t)) or var<0:continue
                    floor,direction=METRICS[k]; v=d.get(k); delta=v-mean if type(v) in (int,float) and math.isfinite(v) else None; threshold=max(floor,4*math.sqrt(var))
                    dest[k]={'samples':n,'mean':round(mean,3),'delta':None if delta is None else round(delta,3),'threshold':round(threshold,3),'baseline_age_seconds':now-t,'state':'learning' if n<30 else 'unknown' if delta is None else 'degraded' if direction*delta>threshold else 'normal'}
                for t,k in c.execute('SELECT ts,kind FROM events WHERE device=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 10',(i,now-900,now)):
                    if k in ('STATION_OBSERVED','STATION_NOT_OBSERVED','STATION_SESSION_RESET','SIGNAL_DEGRADED','RETRY_BURST','BASELINE_SIGNAL_DBM','BASELINE_RETRY_PER_SEC','BASELINE_FAILED_PER_SEC','BASELINE_UTILIZATION'):out['events'].append({'device_id':i,'timestamp':t,'type':k})
        out['events']=sorted(out['events'],key=lambda e:e['timestamp'],reverse=True)[:20]
    except (sqlite3.Error,OSError):return {'status':'unavailable','devices':{},'channel':{},'events':[]}
    return out
