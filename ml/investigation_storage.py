"""Bounded storage diagnostics and case evidence export; no automatic deletion of linked reports."""
import json, sqlite3, hashlib, time
from contextlib import closing
import cases, investigation_lifecycle as lifecycle, unified_investigations as catalog
FILES=sorted({v[0] for v in catalog.SOURCES.values()}|{'incident-cases.sqlite'})
def status(root):
    rows=[]
    for name in FILES:
        p=root/name
        if not p.exists(): rows.append(dict(name=name,status='missing'));continue
        try:
            with closing(sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
                count,free,size=[c.execute('PRAGMA '+k).fetchone()[0] for k in ('page_count','freelist_count','page_size')]
            rows.append(dict(name=name,status='ok',allocated_bytes=count*size,used_bytes=(count-free)*size,wal_bytes=(root/(name+'-wal')).stat().st_size if (root/(name+'-wal')).exists() else 0))
        except (sqlite3.Error,OSError): rows.append(dict(name=name,status='unavailable'))
    return {'databases':rows,'timestamp':int(time.time())}
def export(root,ident):
    case=cases.Store(root).get(ident)
    with lifecycle.db(root) as c:
        links=c.execute('SELECT kind,report_id,ts,note FROM case_links WHERE case_id=? ORDER BY ts,kind,report_id LIMIT 101',(ident,)).fetchall()
    if len(links)>100:raise ValueError('export link limit')
    bundle={'schema':'cyberlab.case.v1','case':case,'reports':[],'limitations':['Manual associations are not causal; missing reports are not reconstructed.','Export is not a signed forensic chain of custody.']}
    for kind,rid,ts,note in links:
        r=catalog.query(root,kind,rid)
        bundle['reports'].append(dict(kind=kind,id=rid,linked=ts,note=note,report=r,status='available' if r else 'unavailable'))
        if len(json.dumps(bundle,ensure_ascii=True).encode())>8*1024*1024:raise ValueError('export size limit')
    raw=json.dumps(bundle,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    return {'bundle_json':raw,'sha256':hashlib.sha256(raw.encode()).hexdigest()}
