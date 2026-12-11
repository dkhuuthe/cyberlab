from contextlib import closing
"""Bounded window inference, local trusted models only."""
import json,time,sqlite3,hashlib,os,math
from pathlib import Path
from export import transform,FEATURES
class Live:
    def __init__(self,root,db,key):
        self.root=root; self.db=db; self.key=key; self.path=root/'active.json'; self.active=None; self.model=None; self.rows=[]; self.error=None; self.last=0; self.seen=set(); self.sink=None
    def select(self,p):
        import sklearn,joblib,numpy
        m=json.loads((p/'model.json').read_text()); f=p/'model.joblib'
        if m['schema']!='cyberlab.model.v1' or m['features']!=FEATURES or m['model']!='iforest' or m['sklearn']!=sklearn.__version__ or m['numpy']!=numpy.__version__ or m['joblib']!=joblib.__version__ or f.is_symlink() or f.stat().st_size>100_000_000 or hashlib.sha256(f.read_bytes()).hexdigest()!=m['model_sha256']: raise ValueError('model incompatible')
        from sklearn.ensemble import IsolationForest
        model=joblib.load(f)
        if type(model)!=IsolationForest or model.n_features_in_!=len(FEATURES):raise ValueError('model type')
        tmp=self.root/'active.tmp';tmp.write_text(json.dumps({'id':p.name}));os.replace(tmp,self.path)
        self.active=p.name;self.model=model;self.rows=[];self.seen=set();self.last=0;self.error=None
    def stop(self):
        self.path.unlink(missing_ok=True);self.active=None;self.model=None;self.rows=[];self.seen=set();self.error=None
    def tick(self):
        if self.model is None:return
        now=int(time.time());key=self.key.read_bytes()
        if len(key)!=32:raise ValueError('invalid key')
        with closing(sqlite3.connect(Path(self.db).resolve().as_uri()+'?mode=ro',uri=True,timeout=2)) as c, c:
            records=c.execute("SELECT ts,body FROM events WHERE source='behavior' AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 4097",(now-180,now)).fetchall()
        if len(records)>4096:raise ValueError('live input limit')
        pending={}; conflicts=set()
        for ts,body in records:
            try:r=transform(json.loads(body),key)
            except (ValueError,TypeError,KeyError,OverflowError):continue
            k=(r['timestamp'],r['device_id'])
            if r['timestamp']!=ts or k in self.seen:continue
            if k in pending and pending[k]!=r:conflicts.add(k)
            pending[k]=r
        keys=sorted(set(pending)-conflicts)
        if keys:
            x=[[pending[k][f] for f in FEATURES] for k in keys];scores=-self.model.decision_function(x);pred=self.model.predict(x)
            batch=[]
            for k,s,v in zip(keys,scores,pred):
                if not math.isfinite(float(s)):continue
                row={'timestamp':k[0],'device_id':k[1],'score':float(s),'flagged':bool(v==-1),'model':self.active};
                batch.append(row)
            if self.sink:self.sink(batch)
            self.rows.extend(batch);self.seen.update((r['timestamp'],r['device_id']) for r in batch)
            self.rows=self.rows[-1000:]
        self.seen={k for k in self.seen if k[0]>=now-180};self.last=now;self.error=None
    def status(self):return {'active':self.active,'last_poll':self.last,'error':self.error,'rows':self.rows[-300:]}
