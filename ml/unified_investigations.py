"""Read-only federated report catalog. Never executes recommendations."""
import json, sqlite3, re
from contextlib import closing
SOURCES={'wifi':('wifi-reports.sqlite','reports','created'), 'file':('file-investigations.sqlite','reports','ts'), 'response':('response-control.sqlite','jobs','updated'), 'security':('unified-ai.sqlite','reports','created'), 'dpi':('unified-ai.sqlite','reports','created')}
def save(root,kind,record):
    import time,secrets
    if kind not in ('security','dpi'):raise ValueError('kind')
    if record.get('state')=='done' and record.get('metrics',{}).get('output_truncated'):record=dict(record,state='partial')
    raw=json.dumps(record,allow_nan=False)
    if len(raw.encode())>262144:raise ValueError('report too large')
    with closing(sqlite3.connect(root/'unified-ai.sqlite',timeout=3)) as c,c:
        c.execute('PRAGMA max_page_count=16384')
        c.execute('CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, created INTEGER, state TEXT, body TEXT, kind TEXT)')
        c.execute('DELETE FROM reports WHERE created<?',(int(time.time())-30*86400,))
        c.execute('DELETE FROM reports WHERE id IN (SELECT id FROM reports ORDER BY created DESC,id DESC LIMIT -1 OFFSET 499)')
        c.execute('INSERT INTO reports VALUES(?,?,?,?,?)',(secrets.token_hex(16),int(time.time()),record['state'],raw,kind))
def query(root,kind='all',ident='',state='',search=''):
    if kind not in ('all',*SOURCES) or (ident and (kind=='all' or not re.fullmatch('[0-9a-f]{32}',ident))) or len(search)>128:raise ValueError('query')
    rows=[]; status={}
    for k,(filename,table,clock) in SOURCES.items():
        if kind not in ('all',k):continue
        path=root/filename
        if not path.exists():status[k]='missing';continue
        try:
            with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
                where=[]; args=[]
                if k in ('security','dpi'):where.append('kind=?');args.append(k)
                if ident:where.append('id=?');args.append(ident)
                sql=f'SELECT id,{clock},body'+(',state' if k!='file' else ',case_id')+f' FROM {table}'
                sql+=(' WHERE '+' AND '.join(where)) if where else ''
                for rid,ts,raw,extra in c.execute(sql+f' ORDER BY {clock} DESC,id DESC LIMIT 500',args):
                    if len(raw)>262144:continue
                    b=json.loads(raw); st=extra if k in ('wifi','security','dpi','response') else b.get('state','unknown')
                    if state and st!=state:continue
                    if search and search.casefold() not in raw.casefold():continue
                    row=dict(id=rid,kind=k,timestamp=ts,state=st,model=b.get('model'),case_id=extra if k=='file' else b.get('case_id'))
                    if ident:return dict(row,report=dict(b,state=st))
                    rows.append(row)
            status[k]='ok'
        except (sqlite3.Error,ValueError,TypeError):status[k]='unavailable'
    if ident:return None
    return {'rows':sorted(rows,key=lambda r:(r['timestamp'],r['id']),reverse=True)[:100],'sources':status,'limit':100}
