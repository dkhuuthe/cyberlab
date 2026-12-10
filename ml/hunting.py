"""Bounded, read-only hunting across retained local evidence. No active probes."""
import json, sqlite3, time, re, hmac, hashlib
from pathlib import Path
from contextlib import closing

SOURCES={'alerts','behavior','tls','ml','flows','dns_answers'}
FIELDS={'hostname','device_id','mac','ip','domain','port','event','any'}
def search(root, db, key, labels, field='any', query='', hours=24, source='all', now=None):
    if field not in FIELDS or source not in SOURCES|{'all'} or not 1<=hours<=168 or len(query)>253: raise ValueError('Invalid hunt filter')
    q=query.strip().lower(); now=int(time.time()) if now is None else now
    if field=='port' and q and (not q.isdecimal() or not 1<=int(q)<=65535):raise ValueError('Invalid port')
    rows=[]; coverage={}; limit=5000
    specs=[(Path(db),'events','source,ts,body','ts',('alerts','behavior','tls')),(root/'ml-history.sqlite','scores','model,timestamp,device_id,score,flagged','timestamp',('ml',)),(root/'network-history.sqlite','observations','source,seen,body','seen',('flows','dns_answers'))]
    for path,table,cols,clock,kinds in specs:
        for kind in kinds:
            if source not in ('all',kind):continue
            try:
                with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
                    c.execute('PRAGMA query_only=ON')
                    sql=f'SELECT {cols} FROM {table} WHERE {clock} BETWEEN ? AND ?'; args=[now-hours*3600,now]
                    if kind!='ml':sql+=' AND source=?';args.append(kind)
                    records=c.execute(sql+f' ORDER BY {clock} DESC LIMIT ?',(*args,limit+1)).fetchall()
            except sqlite3.Error:coverage[kind]={'state':'unavailable'};continue
            coverage[kind]={'state':'ok','scanned':min(limit,len(records)),'truncated':len(records)>limit}
            for record in records[:limit]:
                if kind=='ml':
                    model,ts,d,score,flag=record; v=dict(model=model,device_id=d,score=score,flagged=bool(flag),type='ML_ANOMALY' if flag else 'ML_NORMAL')
                else:
                    _,ts,body=record
                    try:v=json.loads(body)
                    except ValueError:continue
                    if not isinstance(v,dict):continue
                mac=v.get('source_mac') or v.get('mac'); d=v.get('device_id') if kind=='ml' else None
                if isinstance(mac,str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',mac):d=hmac.new(key,mac.lower().encode(),hashlib.sha256).hexdigest()[:32]
                label=labels.get(d,{}) if d else {}
                values={'hostname':[label.get('hostname')],'device_id':[d],'mac':[mac,label.get('mac')],'ip':[v.get(k) for k in ('ip','source_ip','destination_ip','client_ip','server_ip','a_ip','b_ip','source','destination')],'domain':[v.get(k) for k in ('domain','sni','query','qname')],'port':[v.get(k) for k in ('source_port','destination_port','src_port','dst_port','a_port','b_port','port')],'event':[v.get('type'),kind]}
                vals=values[field] if field!='any' else sum(values.values(),[])
                if q and not any((str(x)==q if field=='port' else q in str(x).lower()) for x in vals if x is not None):continue
                rows.append(dict(source=kind,timestamp=ts,time_basis='first_observed' if table=='observations' else 'event',device_id=d,identity=label,event=v.get('type',kind),evidence=v))
    rows.sort(key=lambda r:r['timestamp'],reverse=True)
    counts={s:sum(r['source']==s for r in rows) for s in coverage}
    hints=[]
    if any(r['event']=='ML_ANOMALY' for r in rows):hints.append('Review anomalous feature windows and model quality; anomaly is not proof of compromise.')
    if counts.get('alerts'):hints.append('Review matching IDS rules and original alert context.')
    if counts.get('dns_answers') or counts.get('tls'):hints.append('Compare observed domains with expected applications; DNS/TLS context alone is not malicious.')
    return dict(rows=rows[:200],matches=len(rows),counts=counts,coverage=coverage,limited=len(rows)>200 or any(v.get('truncated') or v['state']!='ok' for v in coverage.values()),hints=hints,identity_scope='current inventory only; no IP-to-device inference',hours=hours)
