"""Read-only operational context; never modifies security scores."""
import sqlite3,json,hmac,hashlib,time
from contextlib import closing
import wifi_soc

def fuse(report, current, previous, key):
    out=dict(report); out['devices']=[dict(d) for d in report['devices']]
    now=report['timestamp']; ts=current.get('timestamp'); valid=current.get('status')=='ok' and type(ts)==int and -5<=now-ts<=60
    channel={'status':current.get('status','unavailable'),'timestamp':ts,'utilization':None,'noise_dbm':None,'frequency_mhz':None,'scope':'shared_ap'}
    out['wifi_channel']=channel; out['wifi_stations']=[]
    for d in out['devices']:d['wifi_link']='not_observed'
    if not valid:
        if current.get('status')=='ok':channel['status']='stale'
        return out
    channel.update(noise_dbm=current.get('noise_dbm'),frequency_mhz=current.get('frequency_mhz'))
    adjacent=previous is not None and 0<ts-previous['timestamp']<=60 and previous['status']=='ok'
    if adjacent:channel['utilization']=wifi_soc.derive([previous,current])[0][-1]['channel_utilization']
    u=channel['utilization'];channel['health']='unknown' if u is None else 'congested' if u>=80 else 'busy' if u>=50 else 'normal'
    devices={d['device_id']:d for d in out['devices']}
    for r in current['stations']:
        ident=hmac.new(key,r['mac'].encode(),hashlib.sha256).hexdigest()[:32]
        row=wifi_soc.derive([previous,current],r['mac'])[0][-1] if adjacent else {}
        signal=r.get('signal_dbm'); retry=row.get('retry_per_sec'); failed=row.get('failed_per_sec'); reasons=[]
        if signal is not None and signal<=-70:reasons.append('weak_signal' if signal<=-80 else 'fair_signal')
        if retry is not None and retry>=20:reasons.append('retry_burst')
        if failed is not None and failed>=1:reasons.append('transmission_failures')
        level='HIGH' if 'weak_signal' in reasons or 'transmission_failures' in reasons else 'MEDIUM' if reasons else 'LOW' if signal is not None and retry is not None and failed is not None else 'UNKNOWN'
        s=dict(device_id=ident,mac=r['mac'],signal_dbm=signal,retry_per_sec=retry,failed_per_sec=failed,link_risk=level,reasons=reasons,security_risk=devices.get(ident,{}).get('risk'),channel_health=channel['health'])
        out['wifi_stations'].append(s)
        if ident in devices:devices[ident]['wifi_link']=level
    return out

def snapshot(report,root,key):
    current=wifi_soc.read(); previous=None
    if current.get('status')=='ok':
        try:
            with closing(sqlite3.connect((root/'wifi-history.sqlite').resolve().as_uri()+'?mode=ro',uri=True,timeout=1)) as c:
                row=c.execute('SELECT body FROM samples WHERE ts<? ORDER BY ts DESC LIMIT 1',(current['timestamp'],)).fetchone()
                if row:previous=json.loads(row[0])
            return fuse(report,current,previous,key)
        except (sqlite3.Error,OSError,ValueError,TypeError,KeyError,AttributeError):pass
    return fuse(report,current,None,key)
