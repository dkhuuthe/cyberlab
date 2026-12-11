from contextlib import closing
"""Local, metadata-only file reputation. No network or automated response."""
import json, re, sqlite3, time
from pathlib import Path
HASH = re.compile(r'[0-9a-f]{64}')
SESSION = re.compile(r'[0-9a-f]{32}')

def reputation(path):
    with Path(path).open('rb') as f: raw=f.read(262145)
    if len(raw)>262144: raise ValueError('reputation size')
    rows=json.loads(raw)
    if not isinstance(rows,list) or len(rows)>2048: raise ValueError('reputation list')
    out={}
    for r in rows:
        h=r['sha256'].lower(); verdict=r['verdict']; label=r['label']
        if not HASH.fullmatch(h) or h in out or verdict not in ('known_benign','suspicious','known_malicious') or not isinstance(label,str) or not 1<=len(label)<=120: raise ValueError('reputation entry')
        out[h]=(verdict,label)
    return out

def assess(session, result, db, rules):
    if not SESSION.fullmatch(session) or result.get('engine_version')!='0.6.4.8': raise ValueError('engine/session')
    rep=reputation(rules); rows=[]
    for r in result['rows'][:64]:
        h=r.get('body_sha256'); n=r.get('declared_bytes')
        if not isinstance(h,str) or not HASH.fullmatch(h) or type(n)!=int or n<=0 or n!=r.get('body_observed_bytes') or r.get('stream_partial') is not False or r.get('state')!='complete_declared_body_candidate': continue
        verdict,label=rep.get(h,('unknown','No local reputation entry'))
        rows.append(dict(session=session,stream=int(r['stream']),direction=int(r['direction']),sha256=h,bytes=n,verdict=verdict,label=label,range_response=bool(r.get('range_response')),multipart=bool(r.get('multipart')),observed_at=int(time.time())))
    with closing(sqlite3.connect(db)) as c, c:
        c.execute('CREATE TABLE IF NOT EXISTS transfers(session TEXT, stream INTEGER, direction INTEGER, sha256 TEXT, ts INTEGER, body TEXT, PRIMARY KEY(session,stream,direction,sha256))')
        for r in rows: c.execute('INSERT OR REPLACE INTO transfers VALUES(?,?,?,?,?,?)',(session,r['stream'],r['direction'],r['sha256'],r['observed_at'],json.dumps(r)))
        c.execute('DELETE FROM transfers WHERE ts < ?', (int(time.time())-30*86400,))
        c.execute('DELETE FROM transfers WHERE rowid IN (SELECT rowid FROM transfers ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET 5000)')
    return {'rows':rows,'note':'HTTP body hash, not necessarily whole file. Local reputation only; unknown is not safe.'}

def history(db):
    if not Path(db).exists(): return {'rows':[]}
    with closing(sqlite3.connect(db)) as c, c: rows=[json.loads(x[0]) for x in c.execute('SELECT body FROM transfers ORDER BY ts DESC,rowid DESC LIMIT 200')]
    return {'rows':rows}
