"""Opt-in candidate training; never activates a model."""
import json, os, time, subprocess, sys, shutil
from pathlib import Path
import numpy as np
import advanced
from train import load, split, FEATURES

def compare(rows, active, candidate):
    a,b,_=split(rows,'iforest')
    x=np.asarray([r[2] for r in a]); z=np.asarray([r[2] for r in b])
    scale=np.maximum(np.std(x,axis=0),1e-9)
    shift=np.abs(np.mean(z,axis=0)-np.mean(x,axis=0))/scale
    p=candidate.predict(z)==-1
    result={'test_rows':len(b),'candidate_flagged_fraction':float(p.mean()),'feature_shift':dict(zip(FEATURES,map(float,shift))), 'drift_warning':bool(np.any(shift>2)), 'decision':'manual_review', 'verified_accuracy':None}
    result['distribution_drift']=advanced.drift(x,z)
    result['candidate_evaluation']=advanced.metrics([r[3] for r in b],p)
    if active is not None:
        q=active.predict(z)==-1
        result['active_evaluation']=advanced.metrics([r[3] for r in b],q)
        result.update(active_flagged_fraction=float(q.mean()),disagreement=float(np.mean(p!=q)))
    return result

def read(root):
    p=root/'learning.json'
    if not p.exists():return {'enabled':False,'interval_hours':24,'hours':24,'last_attempt':0,'state':'idle'}
    return json.loads(p.read_text())

def save(root,v):
    p=root/'learning.tmp';p.write_text(json.dumps(v,allow_nan=False));os.replace(p,root/'learning.json')

def configure(root,v):
    if set(v)!={'enabled','interval_hours','hours'} or type(v['enabled'])!=bool or type(v['interval_hours'])!=int or not 6<=v['interval_hours']<=168 or type(v['hours'])!=int or not 6<=v['hours']<=168:raise ValueError('invalid schedule')
    s=read(root);s.update(v);save(root,s);return s

def due(s,now):return s['enabled'] and now-s['last_attempt']>=s['interval_hours']*3600

def pipeline(root,db,key,base,hours,active,output):
    import joblib
    d=root/('dataset-'+output.split('-')[1]); m=root/output
    def run(script,*args):
        subprocess.run([sys.executable,str(base/script),*map(str,args)],check=True,timeout=600,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={**os.environ,'OMP_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','MKL_NUM_THREADS':'1'})
    try:
        if shutil.disk_usage(root).free<512*1024**2:raise ValueError('low disk')
        run('export.py','--db',db,'--key',key,'--hours',hours,'--out',d)
        rows,meta=load(d);a,b,_=split(rows,'iforest')
        if len(a)<100 or len(b)<20:return {'state':'insufficient_data','dataset':d.name,'train_rows':len(a),'test_rows':len(b)}
        if meta.get('conflicts',0):return {'state':'data_conflicts','dataset':d.name}
        run('train.py','--dataset',d,'--out',m,'--contamination','.02')
        report=compare(rows,active,joblib.load(m/'model.joblib'));report.update(dataset=d.name,candidate=m.name,state='review_required')
        (m/'learning-review.json').write_text(json.dumps(report,allow_nan=False));return report
    except Exception:
        if m.exists():shutil.rmtree(m)
        raise
