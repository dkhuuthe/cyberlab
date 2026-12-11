"""Read-only federated report catalog. Never executes recommendations."""
import json, sqlite3, re
from contextlib import closing
SOURCES={'graph':('unified-ai.sqlite','reports','created'), 'wifi':('wifi-reports.sqlite','reports','created'), 'file':('file-investigations.sqlite','reports','ts'), 'response':('response-control.sqlite','jobs','updated'), 'security':('unified-ai.sqlite','reports','created'), 'dpi':('unified-ai.sqlite','reports','created')}
def save(root,kind,record):
    # Compatibility path uses the same protected retention policy.
    import investigation_lifecycle as lifecycle
    ident=lifecycle.start(root,kind,{})
    lifecycle.finish(root,ident,record)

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
                if k in ('security','dpi','graph'):where.append('kind=?');args.append(k)
                if ident:where.append('id=?');args.append(ident)
                sql=f'SELECT id,{clock},body'+(',state' if k!='file' else ',case_id')+f' FROM {table}'
                sql+=(' WHERE '+' AND '.join(where)) if where else ''
                for rid,ts,raw,extra in c.execute(sql+f' ORDER BY {clock} DESC,id DESC LIMIT 500',args):
                    if len(raw)>262144:continue
                    b=json.loads(raw); st=extra if k in ('wifi','security','dpi','graph','response') else b.get('state','unknown')
                    if state and st!=state:continue
                    if search and search.casefold() not in raw.casefold():continue
                    row=dict(id=rid,kind=k,timestamp=ts,state=st,model=b.get('model'),case_id=extra if k=='file' else b.get('case_id'))
                    if ident:return dict(row,report=dict(b,state=st))
                    rows.append(row)
            status[k]='ok'
        except (sqlite3.Error,ValueError,TypeError):status[k]='unavailable'
    if ident:return None
    return {'rows':sorted(rows,key=lambda r:(r['timestamp'],r['id']),reverse=True)[:100],'sources':status,'limit':100}
