"""Fixed, read-only adapters. Never forward ML credentials to other services."""
import json, http.client

SOURCES = {'ids': (18080, '/api/snapshot'), 'rules': (18081, '/rules'), 'audit': (18081, '/audit')}

def fetch(source, token=None):
    port, path = SOURCES[source]
    headers = {'Accept': 'application/json'}
    if source != 'ids':
        if not isinstance(token,str) or not 1 <= len(token) <= 512 or any(ord(c)<33 or ord(c)>126 for c in token):
            return 401, {'error':'Rule Manager token required'}
        headers['Authorization'] = 'Bearer '+token
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        conn.request('GET', path, headers=headers)
        r = conn.getresponse()
        if r.status != 200:
            return (r.status if r.status in (401,403) else 503), {'error':'Upstream unavailable or authorization denied'}
        raw = r.read(8*1024*1024+1)
        if len(raw)>8*1024*1024: raise ValueError('response limit')
        data=json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))
        if not isinstance(data,dict): raise ValueError('schema')
        return 200,data
    except (OSError,ValueError,http.client.HTTPException):
        return 503,{'error':'Upstream unavailable or invalid response'}
    finally: conn.close()
