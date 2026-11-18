"""Program-held-out evaluation on one host; labels never enter the input matrix."""
from pathlib import Path
import hashlib
import json
import platform
import numpy as np
from . import models

ALIASES={'SPR':'GPUA6000','ICX':'GPU3090','SKX':'SAIL-GPU2huangtianhao'}

def load_dataset(features_path, audit_path, host='SPR'):
    features=json.loads(Path(features_path).read_text(encoding='utf-8'))
    audit=json.loads(Path(audit_path).read_text(encoding='utf-8'))
    source=ALIASES[host]
    lookup={(r['source'],r['id']):r for r in features['rows']}
    rows=[r for r in audit['rows'] if r['host']==source and r['paired_valid']]
    if not rows:raise ValueError('No accepted rows for selected host')
    if len({r['id'] for r in rows})!=len(rows):raise ValueError('Duplicate sample IDs')
    S=[];Z=[];N=[]
    for r in rows:
        f=lookup[source,r['id']]
        if len(f['S'])!=len(features['schema']['S']):raise ValueError('S/schema mismatch')
        if len(f['Z'][host])!=len(features['schema']['Z']):raise ValueError('Z/schema mismatch')
        if not np.isfinite(r['cpi']) or r['cpi']<=0:raise ValueError('Invalid CPI')
        S.append(f['S']);Z.append(f['Z'][host]);N.append(f['Z']['neutral'])
    S=np.asarray(S,dtype=float);Z=np.asarray(Z,dtype=float);N=np.asarray(N,dtype=float)
    return rows,{'S':S,'SZ':np.c_[S,Z],'SNeutral':np.c_[S,N]}

def evaluate(features_path,audit_path,output,host='SPR'):
    output=Path(output)
    if output.exists():raise FileExistsError(output)
    rows,matrices=load_dataset(features_path,audit_path,host)
    groups=np.array([r['program'] for r in rows]);y=np.array([r['cpi'] for r in rows])
    if len(set(groups))<2:raise ValueError('Need at least two independent programs')
    Y=y[:,None];M=np.ones_like(Y,dtype=bool);folds=[]
    for held in sorted(set(groups)):
        tr=groups!=held;te=~tr
        pred={'median':np.full(te.sum(),np.median(y[tr]))}
        for name,x in matrices.items():
            pred['ridge_'+name]=models.ridge(x[tr],Y[tr],M[tr],x[te])[:,0]
            model=models.mlp_fit(x[tr],Y[tr],M[tr])
            pred['mlp_'+name]=models.predict(model,x[te])[:,0]
            if name=='S':
                a,_=models.prepare(x[tr],Y[tr],model['pp']);b,_=models.prepare(x[te],Y[te],model['pp'])
                pred['nearest_S']=y[tr][np.argmin(((b[:,None]-a[None,:])**2).sum(axis=2),axis=1)]
        folds.append({'heldout':str(held),'train':np.flatnonzero(tr).tolist(),'test':np.flatnonzero(te).tolist(),'predictions':{k:v.tolist() for k,v in pred.items()}})
    metrics={}
    for name in folds[0]['predictions']:
        p=np.full(len(y),np.nan)
        for f in folds:p[f['test']]=f['predictions'][name]
        if not np.isfinite(p).all():raise ValueError('Nonfinite prediction')
        v=models.metric(y,p);v['program_macro_mape_percent']=float(np.mean([models.metric(y[groups==g],p[groups==g])['mape_percent'] for g in sorted(set(groups))]));metrics[name]=v
    result={'protocol':'leave_program_single_host','host':host,'status':'development reproduction, not a new workload experiment','input_contract':'S + Phi(S,H); no raw H, machine ID, source CPI or target PMU in inputs; preprocessing fitted on training programs only','HP':models.HP,'rows':[{'id':r['id'],'program':r['program'],'cpi':r['cpi']} for r in rows],'folds':folds,'metrics':metrics,'environment':{'python':platform.python_version(),'numpy':np.__version__},'input_sha256':{str(p):hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in [features_path,audit_path]}}
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,allow_nan=False)
    return {k:round(v['program_macro_mape_percent'],4) for k,v in metrics.items()}
