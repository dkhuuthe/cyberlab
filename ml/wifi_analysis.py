"""Bounded wireless operational analysis, separate from security scoring."""
import math,json,time,re,sqlite3
from contextlib import closing
import wifi_soc,wifi_risk

def number(v,lo,hi):
    return v if type(v) in (int,float) and lo<=v<=hi and math.isfinite(v) else None

def briefing(report,limit=10,root=None):
    c=report.get('wifi_channel',{}); u=number(c.get('utilization'),0,100)
    devices=[]; security={d['device_id']:d for d in report.get('devices',[])}
    for s in report.get('wifi_stations',[])[:limit]:
        if not re.fullmatch('[0-9a-f]{32}',s['device_id']):continue
        devices.append(dict(device_id=s['device_id'],signal_dbm=number(s.get('signal_dbm'),-150,0),retry_per_sec=number(s.get('retry_per_sec'),0,1e9),failed_per_sec=number(s.get('failed_per_sec'),0,1e9),security_risk=number(s.get('security_risk'),0,100),link_risk=s['link_risk'] if s['link_risk'] in ('LOW','MEDIUM','HIGH','UNKNOWN') else 'UNKNOWN'))
    for d in devices:
        components=security.get(d['device_id'],{}).get('components',{})
        d['security_components']={k:number(components[k],0,100) for k in ('signature','dns','behavior','ml') if k in components}
    b=dict(timestamp=report['timestamp'],channel=dict(utilization=u,noise_dbm=number(c.get('noise_dbm'),-150,0),frequency_mhz=number(c.get('frequency_mhz'),1,100000)),devices=devices,limited=len(report.get('wifi_stations',[]))>limit,security_window_seconds=900)

    if root is not None:
        import wifi_correlation
        b["baseline_context"]=wifi_correlation.correlate(b,root)
    return b

def findings(b):
    out=[];u=b['channel']['utilization']
    if u is None:out.append('Channel utilization unavailable; verify adjacent survey samples.')
    elif u>=80:out.append('Shared channel busy; congestion is a possible contributor, not proof of interference.')
    for d in b['devices']:
        if d['link_risk'] in ('HIGH','MEDIUM'):out.append(d['device_id']+': inspect signal, retry and failure rates; compare with workload.')
    return out or ['No elevated link condition observed in available samples; missing metrics are not evidence of health.']

def heatmap(root,hours,now=None):
    if not 1<=hours<=168:raise ValueError('hours')
    now=int(time.time()) if now is None else now
    with closing(sqlite3.connect((root/'wifi-history.sqlite').resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
        raw=c.execute('SELECT body FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 10001',(now-hours*3600,now)).fetchall()
    samples=[json.loads(r[0]) for r in reversed(raw[:10000])]; rows,_=wifi_soc.derive(samples); buckets={}
    for a,b,r in zip(samples,samples[1:],rows[1:]):
        if r['channel_utilization'] is None or a['timestamp']//3600!=b['timestamp']//3600:continue
        dt=b['channel_time_ms']-a['channel_time_ms']; busy=b['channel_busy_ms']-a['channel_busy_ms']; k=(b['timestamp']//3600*3600,b['frequency_mhz']); x=buckets.setdefault(k,[0,0,0]);x[0]+=dt;x[1]+=busy;x[2]+=1
    return {'rows':[dict(timestamp=k[0],frequency_mhz=k[1],utilization=100*v[1]/v[0],samples=v[2],observed_ms=v[0]) for k,v in sorted(buckets.items())],'limited':len(raw)>10000,'first_timestamp':samples[0]['timestamp'] if samples else None,'last_timestamp':samples[-1]['timestamp'] if samples else None}

class History:
    def __init__(self,root):self.path=root/'wifi-risk-history.sqlite'
    def connect(self):
        c=sqlite3.connect(self.path,timeout=2);c.execute('PRAGMA max_page_count=16384');c.execute('CREATE TABLE IF NOT EXISTS risk(ts INTEGER,device TEXT,security REAL,link TEXT,PRIMARY KEY(ts,device))');c.execute('CREATE INDEX IF NOT EXISTS risk_device ON risk(device,ts)');return c
    def tick(self,report):
        ts=report['timestamp']//60*60; stations={s['device_id']:s['link_risk'] for s in report['wifi_stations']}; devices={d['device_id']:d['risk'] for d in report['devices']}
        with closing(self.connect()) as c,c:
            c.execute('DELETE FROM risk WHERE ts<?',(ts-7*86400,));c.executemany('INSERT OR IGNORE INTO risk VALUES(?,?,?,?)',[(ts,i,devices.get(i),stations.get(i,'UNKNOWN')) for i in sorted(devices.keys()|stations.keys())]);c.execute('DELETE FROM risk WHERE rowid IN (SELECT rowid FROM risk ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET 100000)')
    def get(self,hours,device):
        if not 1<=hours<=168 or not re.fullmatch('[0-9a-f]{32}',device):raise ValueError('query')
        with closing(self.connect()) as c:rows=c.execute('SELECT ts,security,link FROM risk WHERE device=? AND ts>=? ORDER BY ts DESC LIMIT 1001',(device,int(time.time())-hours*3600)).fetchall()
        return {'rows':[dict(timestamp=t,security_risk=s,link_risk=l) for t,s,l in reversed(rows[:1000])],'limited':len(rows)>1000}
    def run(self,risk,root,key):
        while True:
            try:self.tick(wifi_risk.snapshot(risk.snapshot(),root,key.read_bytes()))
            except Exception as e:print('wifi risk history:',type(e).__name__,flush=True)
            time.sleep(60)

def narrative(b,backend,model,config,metrics):
    import analyst,distributed
    start=time.monotonic()
    if model not in analyst.models(backend):raise ValueError('Model unavailable')
    budget={'quick':512,'standard':1024,'deep':2048}.get(config.get('mode'),1024)
    prompt=('Viết tiếng Việt, tối đa 8 câu, không lặp JSON. -40 và -38 dBm là tín hiệu tốt; RSSI <= -70 mới cảnh báo, <= -80 yếu. Retry là truyền lại frame, không phải reconnect. Risk 0 không chứng minh an toàn. null là thiếu dữ liệu. Channel dùng chung, không suy ra tấn công. Baseline delta là so sánh với trung bình học được, learning/unknown không phải bình thường. Event cùng cửa sổ không chứng minh quan hệ nhân quả. Chỉ nêu giả thuyết và kiểm tra thủ công. Kết thúc bằng END_REPORT. Evidence: '+json.dumps(b,allow_nan=False,separators=(',',':')))
    if backend=='ollama':
        v=distributed.request(backend,'/api/generate',dict(model=model,prompt=prompt,stream=False,options=dict(num_predict=budget,temperature=.1)),timeout=config['timeout']);text=v['response'];reason=v.get('done_reason');tokens=v.get('eval_count')
    else:
        v=distributed.request(backend,'/v1/chat/completions',dict(model=model,messages=[dict(role='user',content=prompt)],stream=False,max_tokens=budget,temperature=.1),timeout=config['timeout']);text=v['choices'][0]['message']['content'];reason=v['choices'][0].get('finish_reason');tokens=v.get('usage',{}).get('completion_tokens')
    if not isinstance(text,str) or not text.strip():raise ValueError('Empty response')
    complete=reason=='stop' and text.rstrip().endswith('END_REPORT') and len(text)<=24000
    metrics.update(duration_seconds=round(time.monotonic()-start,3),finish_reason=reason,output_tokens=tokens,max_tokens=budget,output_truncated=reason in ('length','max_tokens') or len(text)>24000,report_complete=complete)
    return text[:24000].rstrip().removesuffix('END_REPORT').rstrip()

def verified_summary(b):
    u=b['channel']['utilization']; lines=['DỮ LIỆU KIỂM CHỨNG (không phải LLM)', 'Channel utilization: '+('không có dữ liệu' if u is None else f'{u:.2f}%')]
    for d in b['devices']:
        s=d['signal_dbm']; quality='không rõ' if s is None else 'yếu' if s<=-80 else 'cần theo dõi' if s<=-70 else 'tốt'
        lines.append(f"{d['device_id']}: RSSI {s} dBm ({quality}); retry/s {d['retry_per_sec']}; failed/s {d['failed_per_sec']}; Security Risk {d['security_risk']}; Link Risk {d['link_risk']}.")
    ctx=b.get('baseline_context',{})
    if ctx:
        lines.append('Baseline context: '+ctx['status'])
        for i,metrics in list(ctx['devices'].items())+[('channel',ctx['channel'])]:
            for k,v in metrics.items():lines.append(f"{i} {k}: {v['state']}; delta={v['delta']}; n={v['samples']}")
        lines.append(f"Recent operational events: {len(ctx['events'])}; temporal context only.")
    lines.append('Retry là truyền lại frame, không phải kết nối lại. Risk 0 không chứng minh an toàn. None là thiếu dữ liệu. Không tự động thay đổi mạng.')
    return '\n'.join(lines)
