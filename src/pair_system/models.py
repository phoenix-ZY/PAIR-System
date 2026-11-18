"""Grouped leave-one-service-run-out, fixed hyperparameters, NumPy-only models."""
from pathlib import Path
import json,os,sys,hashlib,platform,argparse
os.environ.setdefault('OPENBLAS_NUM_THREADS','1')
import numpy as np
P=Path(__file__).resolve().parent;D=P/'data'
HP={'hidden':16,'steps':400,'learning_rate':.005,'weight_decay':.01,'seed':42,'ridge_alpha':10.0}
def transform(y):
 z=y.copy();z[:,0]=np.log(np.maximum(z[:,0],1e-12));z[:,1:7]=np.log1p(z[:,1:7]);return z
def inverse(z):
 y=z.copy();y[:,0]=np.exp(np.clip(y[:,0],-20,20));y[:,1:7]=np.maximum(0,np.expm1(np.clip(y[:,1:7],-20,20)));y[:,7:]=np.clip(y[:,7:],0,1);return y
def preprocessing(X,Y,M):
 med=np.array([np.median(c[np.isfinite(c)]) if np.isfinite(c).any() else 0. for c in X.T]);X=np.where(np.isfinite(X),X,med)
 xm=np.mean(X,axis=0);xs=np.std(X,axis=0);candidate=xs>1e-10;keep=np.zeros(X.shape[1],dtype=bool)
 normalized=(X-xm)/np.where(candidate,xs,1);chosen=[]
 keep=candidate.copy()
 z=transform(Y);ym=np.array([np.mean(z[M[:,j],j]) if M[:,j].any() else 0 for j in range(Y.shape[1])]);ys=np.array([np.std(z[M[:,j],j]) if M[:,j].any() else 1 for j in range(Y.shape[1])]);ys[ys<1e-8]=1
 return {'impute':med,'xm':xm,'xs':np.where(xs>1e-10,xs,1),'keep':keep,'ym':ym,'ys':ys}
def prepare(X,Y,pp):
 X=np.where(np.isfinite(X),X,pp['impute'])
 x=np.clip(((X-pp['xm'])/pp['xs'])[:,pp['keep']],-10,10);y=(transform(Y)-pp['ym'])/pp['ys'];return x,y
def mlp_fit(X,Y,M):
 pp=preprocessing(X,Y,M);x,y=prepare(X,Y,pp);y=np.where(M,y,0)
 rng=np.random.default_rng(HP['seed']);h=HP['hidden'];o=Y.shape[1]
 params=[rng.normal(0,np.sqrt(1/max(1,x.shape[1])),(x.shape[1],h)),np.zeros(h),rng.normal(0,.1,(h,o)),np.zeros(o)]
 ma=[np.zeros_like(p) for p in params];va=[np.zeros_like(p) for p in params]
 active=(M.sum(axis=0)>0);scale=M/np.maximum(M.sum(axis=0),1)/max(1,active.sum());history=[]
 for step in range(1,HP['steps']+1):
  W,b,V,c=params;hidden=np.tanh(x@W+b);out=hidden@V+c;err=out-y
  dy=2*err*scale;dh=(dy@V.T)*(1-hidden*hidden)
  grads=[x.T@dh+HP['weight_decay']*W,dh.sum(axis=0),hidden.T@dy+HP['weight_decay']*V,dy.sum(axis=0)]
  for i,g in enumerate(grads):
   ma[i]=.9*ma[i]+.1*g;va[i]=.999*va[i]+.001*g*g
   params[i]-=HP['learning_rate']*(ma[i]/(1-.9**step))/(np.sqrt(va[i]/(1-.999**step))+1e-8)
  if step in [1,100,200,400]:history.append({'step':step,'masked_standardized_loss':float(np.sum(err*err*scale))})
 return {'pp':pp,'weights':params,'history':history}
def predict(model,X):
 pp=model['pp'];x,_=prepare(X,np.ones((len(X),len(pp['ym']))),pp);W,b,V,c=model['weights'];z=np.tanh(x@W+b)@V+c;return inverse(z*pp['ys']+pp['ym'])
def ridge(X,Y,M,Xte):
 pp=preprocessing(X,Y,M);x,y=prepare(X,Y,pp);xt,_=prepare(Xte,np.ones((len(Xte),Y.shape[1])),pp);x=np.c_[np.ones(len(x)),x];xt=np.c_[np.ones(len(xt)),xt];pred=np.zeros((len(xt),Y.shape[1]));pen=np.eye(x.shape[1])*HP['ridge_alpha'];pen[0,0]=0
 for j in range(Y.shape[1]):
  take=M[:,j]
  if take.any():pred[:,j]=xt@np.linalg.solve(x[take].T@x[take]+pen,x[take].T@y[take,j])
 return inverse(pred*pp['ys']+pp['ym'])
def metric(y,p):
 e=p-y
 result={'n':len(y),'mae':float(np.mean(abs(e))),'rmse':float(np.sqrt(np.mean(e*e))),'median_ae':float(np.median(abs(e))),'mean_truth':float(np.mean(y)),'nmae_mean':float(np.mean(abs(e))/max(1e-12,np.mean(abs(y))))}
 if np.all(y>0):result['mape_percent']=float(np.mean(abs(e)/y)*100)
 return result
def serial(v):
 if isinstance(v,np.ndarray):return v.tolist()
 if isinstance(v,dict):return {k:serial(x) for k,x in v.items()}
 if isinstance(v,list):return [serial(x) for x in v]
 return v