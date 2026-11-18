from pathlib import Path
import json,time,os,hashlib
def save(p,v):
 t=p.with_name(p.name+'.partial');t.write_text(json.dumps(v,indent=2));t.replace(p)
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def stat():
 return {v[0]:list(map(int,v[1:9])) for x in Path('/proc/stat').read_text().splitlines() if (v:=x.split()) and v[0].startswith('cpu') and v[0]!='cpu'}
def expand(s):
 out=[]
 for x in s.split(','):
  if '-' in x:a,b=map(int,x.split('-'));out.extend(range(a,b+1))
  else:out.append(int(x))
 return out
def choose():
 a=stat();time.sleep(.5);b=stat();busy={int(k[3:]):1-(b[k][3]+b[k][4]-v[3]-v[4])/max(1,sum(b[k])-sum(v)) for k,v in a.items()}
 good=[]
 for c in sorted(os.sched_getaffinity(0)):
  sib=expand(Path(f'/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list').read_text().strip())
  if c>=4 and max(busy[x] for x in sib)<=.05:good.append(c)
 if len(good)<3:raise RuntimeError('Not enough quiet logical CPUs')
 c=good[0];sib=expand(Path(f'/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list').read_text().strip())
 other=[x for x in good if x not in sib];return c,other[0],other[1],busy
