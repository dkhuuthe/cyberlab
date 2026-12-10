#!/usr/bin/env python3
import argparse,csv,hashlib,json,math,os,re,sys
from pathlib import Path
import numpy as np
import sklearn,joblib
from sklearn.ensemble import IsolationForest,RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support,confusion_matrix
FEATURES='tx_packets tx_bytes destinations ports dns_packets rx_packets rx_bytes tx_packets_per_sec rx_packets_per_sec tx_bytes_per_sec rx_bytes_per_sec dns_packet_fraction tx_bytes_per_packet rx_bytes_per_packet'.split()
LABELS={'unknown':-1,'normal':0,'benign_anomaly':0,'anomaly':-1,'malicious':1}
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def load(d,labels=None):
    m=json.loads((d/'manifest.json').read_text()); p=d/'features.csv'
    if m['schema']!='cyberlab.behavior.v1' or m['features']!=FEATURES or p.stat().st_size>100_000_000 or digest(p)!=m['sha256']['features.csv']: raise ValueError('dataset schema/checksum/size mismatch')
    rows=[]; seen=set(); overrides={}
    if labels:
        with open(labels,newline='') as f:
            for r in csv.DictReader(f):
                k=(int(r['timestamp']),r['device_id']); l=r['label']
                if k in overrides or l not in LABELS: raise ValueError('invalid label override')
                overrides[k]=l
    with p.open(newline='') as f:
        for r in csv.DictReader(f):
            t=int(r['timestamp']); dev=r['device_id']; k=(t,dev); x=[float(r[n]) for n in FEATURES]; l=overrides.pop(k,r['label'])
            if k in seen or t<=0 or not re.fullmatch('[0-9a-f]{32}',dev) or l not in LABELS or any(not math.isfinite(v) or not 0<=v<=2**53 for v in x) or not 0<=x[11]<=1: raise ValueError('invalid row')
            seen.add(k); rows.append((t,dev,x,LABELS[l]))
            if len(rows)>100000: raise ValueError('row limit')
    if overrides or len(rows)!=m['rows']: raise ValueError('unmatched labels or row count')
    return sorted(rows),m

def split(rows,kind):
    times=sorted({r[0] for r in rows}); cut=times[int(len(times)*.8)] if times else 0
    # Keep a 65-second gap to avoid overlapping observation windows.
    a=[r for r in rows if r[0]<cut-65]; b=[r for r in rows if r[0]>=cut]
    a=[r for r in a if r[3] in ([0,1] if kind=='rf' else [-1,0])]
    return a,b,cut

def train(rows,kind,contamination):
    a,b,cut=split(rows,kind)
    if len(a)<100 or len(b)<20: raise ValueError('need >=100 eligible train rows and >=20 test rows after time split')
    x=np.array([r[2] for r in a]); y=np.array([r[3] for r in a]); z=np.array([r[2] for r in b]); truth=np.array([r[3] for r in b])
    if kind=='rf':
        if min(np.sum(y==0),np.sum(y==1))<20: raise ValueError('RF needs >=20 verified rows per class in training')
        model=RandomForestClassifier(n_estimators=100,max_depth=12,class_weight='balanced',random_state=42,n_jobs=1).fit(x,y); scores=model.predict_proba(z)[:,1]; pred=(scores>=.5).astype(int)
    else:
        model=IsolationForest(n_estimators=100,max_samples=min(256,len(a)),contamination=contamination,random_state=42,n_jobs=1).fit(x); scores=-model.decision_function(z); pred=(model.predict(z)==-1).astype(int)
    mask=truth>=0; report={'train_rows':len(a),'test_rows':len(b),'test_start':cut,'flagged':int(pred.sum()),'flagged_fraction':float(pred.mean()),'verified_test_rows':int(mask.sum()),'metrics':None}
    if set(truth[mask])=={0,1}:
        p,r,f,_=precision_recall_fscore_support(truth[mask],pred[mask],average='binary',zero_division=0); tn,fp,fn,tp=confusion_matrix(truth[mask],pred[mask],labels=[0,1]).ravel(); report['metrics']={'precision':p,'recall':r,'f1':f,'false_positive_rate':float(fp/(fp+tn)),'confusion_matrix':[[int(tn),int(fp)],[int(fn),int(tp)]]}
    return model,report,b,scores,pred

def main():
    p=argparse.ArgumentParser();p.add_argument('--dataset',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--labels',type=Path);p.add_argument('--model',choices=['iforest','rf'],default='iforest');p.add_argument('--contamination',type=float,default=.02);a=p.parse_args()
    if not 0<a.contamination<=.5:p.error('contamination must be in (0,.5]')
    rows,m=load(a.dataset,a.labels); model,report,b,scores,pred=train(rows,a.model,a.contamination)
    a.out.mkdir(mode=0o700,exist_ok=False); joblib.dump(model,a.out/'model.joblib',compress=3)
    with (a.out/'scores.csv').open('x',newline='') as f:
        w=csv.writer(f);w.writerow(['timestamp','device_id','score','flagged','verified_label']);w.writerows((r[0],r[1],float(s),int(v),r[3]) for r,s,v in zip(b,scores,pred))
    meta={'schema':'cyberlab.model.v1','model':a.model,'version':a.out.name,'features':FEATURES,'sklearn':sklearn.__version__,'numpy':np.__version__,'joblib':joblib.__version__,'python':sys.version,'dataset_sha256':m['sha256']['features.csv'],'labels_sha256':digest(a.labels) if a.labels else None,'contamination':a.contamination if a.model=='iforest' else None,'seed':42,'model_sha256':digest(a.out/'model.joblib'),'evaluation':report}
    (a.out/'model.json').write_text(json.dumps(meta,indent=2,allow_nan=False)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    os.umask(0o077)
    try: main()
    except (ValueError,OSError,KeyError) as e: raise SystemExit(str(e))
