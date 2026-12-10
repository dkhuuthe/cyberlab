"""Local evaluation and explicit candidate review; no automatic activation."""
import json, csv, os, hashlib
import numpy as np
from train import load, FEATURES, LABELS
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

def drift(x,z):
    out={}
    for i,name in enumerate(FEATURES):
        a,b=x[:,i],z[:,i]; edges=np.unique(np.quantile(a,np.linspace(0,1,11))[1:-1]); edges=np.r_[-np.inf,edges,np.inf]
        p=np.histogram(a,edges)[0]+.5; q=np.histogram(b,edges)[0]+.5;p=p/p.sum();q=q/q.sum()
        values=np.sort(np.unique(np.r_[a,b])); ks=float(np.max(np.abs(np.searchsorted(np.sort(a),values,side='right')/len(a)-np.searchsorted(np.sort(b),values,side='right')/len(b))))
        out[name]={'psi':float(np.sum((q-p)*np.log(q/p))), 'ks_distance':ks}
    return out

def metrics(truth,pred):
    y=np.asarray(truth);p=np.asarray(pred,dtype=int);mask=y>=0
    result={'verified':int(mask.sum()),'metrics':None}
    if set(y[mask])=={0,1}:
        a,b,c,_=precision_recall_fscore_support(y[mask],p[mask],average='binary',zero_division=0)
        tn,fp,fn,tp=confusion_matrix(y[mask],p[mask],labels=[0,1]).ravel()
        result['metrics']={'precision':float(a),'recall':float(b),'f1':float(c),'false_positive_rate':float(fp/(fp+tn)),'confusion_matrix':[[int(tn),int(fp)],[int(fn),int(tp)]]}
    return result

def label(d,v):
    if set(v)!={'timestamp','device_id','label'} or type(v['timestamp'])!=int or v['label'] not in LABELS:raise ValueError('invalid label')
    rows,_=load(d);k=(v['timestamp'],v['device_id'])
    if not any(r[:2]==k for r in rows):raise ValueError('unknown row')
    p=d/'labels.csv'; labels={}
    if p.exists():
        with p.open() as f:
            for r in csv.DictReader(f):labels[(int(r['timestamp']),r['device_id'])]=r['label']
    labels[k]=v['label'];tmp=d/'labels.tmp'
    with tmp.open('w') as f:
        w=csv.writer(f);w.writerow(['timestamp','device_id','label']);w.writerows((*k,l) for k,l in sorted(labels.items()))
    os.replace(tmp,p);return {'labels':len(labels)}

def review(p,decision):
    if decision not in ('approved','rejected') or not (p/'learning-review.json').is_file():raise ValueError('invalid review')
    report=json.loads((p/'learning-review.json').read_text());meta=json.loads((p/'model.json').read_text())
    if report.get('state')!='review_required':raise ValueError('invalid candidate')
    v={'decision':decision,'model_sha256':meta['model_sha256'],'report_sha256':hashlib.sha256((p/'learning-review.json').read_bytes()).hexdigest()}
    tmp=p/'approval.tmp';tmp.write_text(json.dumps(v));os.replace(tmp,p/'approval.json');return v

def require_approval(p):
    if not (p/'learning-review.json').exists():return
    v=json.loads((p/'approval.json').read_text());m=json.loads((p/'model.json').read_text())
    if v.get('decision')!='approved' or v.get('model_sha256')!=m['model_sha256'] or v.get('report_sha256')!=hashlib.sha256((p/'learning-review.json').read_bytes()).hexdigest():raise ValueError('candidate approval required')
