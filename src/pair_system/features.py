"""All implemented candidate families. No workload timing or target PMU in inputs."""
from pathlib import Path, PureWindowsPath
import json,csv,math,ast,collections,random,re,numpy as np
import argparse
P=Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--data-dir',type=Path,required=True)
parser.add_argument('--output',type=Path,required=True)
parser.add_argument('--sources',nargs='+',default=['GPUA6000'])
args=parser.parse_args()
D=args.data_dir.resolve()
definitions=json.loads((P/'feature_names.json').read_text())
if args.output.exists():raise FileExistsError(args.output)

def literals(path,names):
 out={}
 for n in ast.parse(path.read_text(encoding='utf-8')).body:
  if isinstance(n,ast.Assign):
   for t in n.targets:
    if isinstance(t,ast.Name) and t.id in names:out[t.id]=ast.literal_eval(n.value)
 return out
base=definitions['base'];ad=definitions['address'];fpn=definitions['fp']
extra=['scalar_fp64','integer_div','fma','locked_or_xchg','fence','pause','prefetch','direct_unconditional','load_operand_bytes','store_operand_bytes','ymm','zmm','read_registers','write_registers','load_and_store','unclassified','parents','multiple_parents','no_observed_parent','load_depth_sum','branch_unit_ancestor','branch_load_dependent','branch_load_sensitivity','branch_load_depth']
bank=json.loads((D/'hardware_banks_full.json').read_text())['banks'];audit=json.loads((D/'work_pair_audit.json').read_text());bounds={(r['host'],r['id']):r for r in audit['rows'] if r.get('start') is not None}
def load(p):return [{k:float(v) for k,v in r.items()} for r in csv.DictReader(p.open())]
def stats(v,w):
 v=np.asarray(v);w=np.asarray(w);ix=np.argsort(v,kind='stable');cw=np.cumsum(w[ix]);return [float(np.average(v,weights=w))]+[float(v[ix[min(len(v)-1,np.searchsorted(cw,q*cw[-1]))]]) for q in [.5,.9]]
def pebs(path,times,tid):
 samples=[];raw=0
 pat=r'\s*(\S+)\s+(\d+)\s+\[(\d+)\]\s+(\d+)\.(\d+):\s+(\d+)\s+cpu/[^:]+:\s+([0-9a-f]+)\s+([0-9a-f]+)\s+.*?\s+(\d+)\s+([0-9a-f]+)\s*$'
 for line in path.read_text().splitlines():
  m=re.match(pat,line)
  if not m:continue
  raw+=1;comm,thread,cpu,sec,frac,period,addr,src,weight,ip=m.groups();t=int(sec)*10**9+int(frac.ljust(9,'0'));addr=int(addr,16)
  if addr and int(thread)==tid and times[0]<=t<=times[1]:samples.append((t,addr))
 samples.sort();meta={'raw':raw,'prefix_samples':len(samples),'budget':64,'draws':8}
 if len(samples)<64:return [None]*8+[0.],meta
 def entropy(x):return -sum(c/64*math.log2(c/64) for c in collections.Counter(x).values())/6
 rng=random.Random(1701);values=[]
 for _ in range(8):
  a=[samples[i][1] for i in sorted(rng.sample(range(len(samples)),64))];ln=[x//64 for x in a];pg=[x//4096 for x in a];pc=collections.Counter(pg)
  values.append([len(set(ln))/64,len(pc)/64,entropy(pg),max(pc.values())/64,entropy([x%64 for x in a]),entropy([x%4096//64 for x in a]),sum(x==y for x,y in zip(ln,ln[1:]))/63,sum(x==y for x,y in zip(pg,pg[1:]))/63,1.])
 return np.mean(values,axis=0).tolist(),meta
rows=[];schema=None
for source in args.sources:
 for root in sorted((D/'replay_data_full'/source).iterdir()):
  bound=bounds.get((source,root.name))
  if bound is None:continue
  out={'source':source,'id':root.name,'Z':{},'Q':{}};sref=None
  for h in ['SPR','ICX','SKX','neutral']:
   if not (root/(h+'.summary.json')).exists():continue
   summary=json.loads((root/(h+'.summary.json')).read_text());assert summary['decode_bad']==summary['noncontrol_gaps']==0
   b,a,f,e=[load(root/(h+suf)) for suf in ['.blocks.csv','.address.csv','.fp.csv','.extra.csv']]
   assert len(b)==len(a)==len(f)==len(e) and all(v['n']==u['n']==x['n']==q['n'] for v,u,x,q in zip(b,a,f,e))
   w=[v['n'] for v in b];assert sum(w)==bound['prefix_n']
   scol={};zcol={};channels={};formulas={}
   def add(kind,name,vals,channel,formula):
    (scol if kind=='S' else zcol)[name]=vals;channels[name]=channel;formulas[name]=formula
   for j,name in enumerate(base['S_NAMES']):add('S','base/'+name,[v[f's{j}'] if j<22 else v[['code_lines','code_pages'][j-22]] for v in b],'mix_control_dependency','previous software block summary')
   for j,name in enumerate(extra):add('Z' if j==22 else 'S','extra/'+name,[v[f'e{j}'] for v in e],'multiscale_dependency','previous extra instruction/parent/load-depth block summary; e22 uses H')
   for name in ['raw_p50','raw_p90','load_depth_max_per_instruction']+[t+str(k) for k in [64,256,1024] for t in ['unit','dep','sensitivity']]:
    add('Z' if name.startswith(('dep','sensitivity')) else 'S','extra/'+name,[v[name] for v in e],'multiscale_dependency','partial dependency inside fixed 64/256/1024 instruction subblocks; not a ROB simulation')
   for j,name in enumerate(ad['A_NAMES']):add('S','address/'+name,[v[f'a{j}'] for v in a],'address_structure','conservative affine/value provenance; no complete real address trace')
   for j,name in enumerate(fpn['S']):add('S','fp/'+name,[v[f's{j}'] for v in f],'fp_forms','previous FP64 form/lane semantics fraction')
   for j,name in enumerate(base['Z_NAMES']):add('Z','base/'+name,[v[f'z{j}'] for v in b],'base_interaction','previous representative response and partial graph formula')
   for j,name in enumerate(base['J_NAMES']):add('Z','base_joint/'+name,[v[f'j{j}'] for v in b],'component_joint','previous joint expression evaluated before block aggregation')
   for j,name in enumerate(ad['AZ_NAMES']):add('Z','address/'+name,[v[f'az{j}'] for v in a],'address_response','previous address relations multiplied by low/high/K8 conditional responses')
   for j,name in enumerate(fpn['Z']):add('S' if j==7 else 'Z','fp/'+name,[v[f'z{j}'] for v in f],'fp_response','previous lane-aware partial measured-edge path/service')
   for j,name in enumerate(fpn['Q']):add('Z','coverage/fp_'+name,[v[f'q{j}'] for v in f],'coverage','measurement/semantic coverage; no direct H values')
   for name in ['latency_coverage','throughput_coverage']:add('Z','coverage/'+name,[v[name] for v in b],'coverage','fraction assigned a measured representative response')
   def c(n,size=0):return 1. if h=='neutral' else bank[h]['responses'].get(n+':'+str(size),float('nan'))
   bp=1. if h=='neutral' else bank[h]['branch_delta_cycles_per_extra_miss'];l1i=32768 if h=='neutral' else bank[h]['L1I_bytes']
   more={};meta={}
   def push(kind,name,val,channel,formula):more.setdefault(name,[]).append(val);meta[name]=(kind,channel,formula)
   for v,x,ff in zip(b,a,f):
    ld,st,br=v['s0'],v['s1'],v['s2'];E,dep=ff['z0'],ff['z3'];size=v['code_lines']*64
    nsz=min([256,4096,32768,131072,524288,2097152],key=lambda q:abs(math.log2(max(1,size)/q)));jsz=min([4096,32768,131072,524288,2097152],key=lambda q:abs(math.log2(max(1,size)/q)))
    nop,jmp=c('nop4_'+str(nsz)),c('jump64_'+str(jsz))
    for name,val,formula in [('nop_footprint',nop,'nearest NOP footprint probe at code footprint'),('jump_footprint',jmp,'nearest JMP/NOP footprint probe at code footprint'),('path_delta',jmp-nop,'signed JMP/NOP minus NOP response'),('branch_joint',jmp*br,'JMP-body reference times branch fraction')]:push('Z','frontend/'+name,val,'frontend',formula)
    for name,val in [('entropy',br*v['s15']*bp),('flip',br*v['s16']*bp),('dependency',br*v['s15']*bp*dep),('load_depth',br*x['a14']*bp)]:push('Z','branch/'+name,val,'branch','branch density x pattern/dependency x fixed extra-miss response; not a miss probability')
    lr,sr=ld*c('hot_load64'),st*c('hot_store64');frac=v['s7']+v['s8'];ratio=v['s7']/frac if frac else .5;q=min([.25,.5,.75],key=lambda q:abs(q-ratio));mix=frac*c('mix_add_imul_'+str(int(q*4))+'of4')
    vals={'hot_load_store_max':max(lr,sr),'hot_load_store_sum':lr+sr,'compute_hot_memory_max':max(E,dep,lr,sr),'store_dependency_joint':sr*dep,'alu_mul_mix':mix,'mix_delta':mix-max(v['s7']*c('addreg64_8'),v['s8']*c('imul64_8'))}
    for name,val in vals.items():push('Z','execution/'+name,val,'execution','previous measured hot load/store or ADD/IMUL mixture combined with software demand; conditional service')
    for ws in [16384,131072,1048576,8388608,67108864]:
     for k in [1,4,8]:
      service=ld*c('pointer_'+str(k),ws);name=f'ws{ws}_k{k}'
      push('Z','memory/'+name,service,'memory_scenarios','load fraction x fixed WS/K response; application WS/K not inferred')
      push('Z','overlap/'+name,max(E,service) if math.isfinite(service) else float('nan'),'component_joint','max(measured execution service, conditional WS/K load service)')
    for name,val in [('load_address_depth',ld*x['a14']),('store_address_repeat',st*x['a1']),('address_unknown_load',ld*x['a9']),('dependency_branch_entropy',v['s19']*v['s15'])]:push('S','structure_joint/'+name,val,'software_joint','previous same-block software structure product')
    push('Z','frontend/branch_code_pressure',br*size/l1i,'frontend','branch fraction x code footprint / measured L1I capacity')
    for name,val in [('nop_range',256<=size<=2097152),('jump_range',4096<=size<=2097152),('mix_range',bool(frac) and .25<=ratio<=.75)]:push('Z','support/'+name,float(val),'coverage','software demand within measured fixed response range')
   for name,vals in more.items():kind,ch,fo=meta[name];add(kind,name,vals,ch,fo)
   S=sum((stats(v,w) for v in scol.values()),[]);Z=[]
   for v in zcol.values():Z.extend(stats(v,w) if all(math.isfinite(x) for x in v) else [None]*3)
   if sref is not None:assert np.max(abs(np.array(S)-np.array(sref)))<1e-10,'S depends on H'
   sref=S;out['Z'][h]=Z;out['Q'][h]={'instructions':sum(w),'blocks':len(w),'unknown_latency_fraction':1-np.average([v['q0'] for v in f],weights=w)}
   current={'S':[n+'_'+q for n in scol for q in ['mean','p50','p90']]+['pebs/'+n for n in ad['P_NAMES']],'Z':[n+'_'+q for n in zcol for q in ['mean','p50','p90']],'channels':channels,'formulas':formulas}
   if schema is None:schema=current
   else:assert schema==current
  if sref is None:continue
  raw=D/source/'aligned'/bound.get('directory',root.name);
  if not raw.exists():raw=D/source/'aligned'/PureWindowsPath(bound['path']).name
  if not raw.exists():raise FileNotFoundError(raw)
  m=json.loads((raw/'manifest.json').read_text());pv,pm=pebs(raw/'pebs.txt',bound['prefix_time_ns'],m['tid'])
  out['S']=sref+pv;out['pebs']=pm
  sm=dict(zip(schema['S'],out['S']));raw=np.array([sm['base/'+name+'_mean'] for name in base['S_NAMES']]);fs=np.array([sm['fp/'+name+'_mean'] for name in fpn['S']]);sg=np.delete(raw,5);sg[4]=raw[4]+raw[5];sg[12]=raw[13]+fs[18]+fs[19]
  sc=sg.tolist()+[float(fs[ix].sum()) for ix in [[0,1,4,6,7,10],[2,5,8,11],[3,9],list(range(12,18))]]+[sm['address/'+ad['A_NAMES'][i]+'_mean'] for i in [7,14]]
  assert len(sc)==29;out['SC']=sc
  compact_z=['fp/extended_service_max','execution/alu_mul_mix','fp/destination_edge_partial_path','fp/conditional_load_sensitivity','frontend/nop_footprint','frontend/path_delta','branch/entropy','branch/load_depth','execution/hot_load_store_max','address/address_depth_latency_sensitivity','overlap/ws16384_k8','overlap/ws8388608_k1']
  zix=[schema['Z'].index(n+'_'+q) for n in compact_z for q in ['mean','p90']];out['ZC']={h:[v[i] for i in zix] for h,v in out['Z'].items()}
  rows.append(out)
schema['compressed_control']={'S':29,'Z':24,'scope':'same new windows and full measured H; compressed software summary and12 mechanism means/p90. Diagnostic only; main model uses all S/Z.'}
args.output.parent.mkdir(parents=True,exist_ok=True)
with args.output.open('x') as f:json.dump({'schema':schema,'rows':rows,'contract':'S + Z only; no raw H/machine ID/source CPI/target PMU. Fixed block distributions mean,p50,p90. PEBS uses source prefix address-only fixed budget64, latency/data_src excluded. Missing measurements null, train-fold imputation; source PEBS valid-budget flag explicit.','hardware_scope':'same fixed probes on all3; shared representative lookup plus conditional scenarios; no exact ROB, full address recovery or inferred miss probabilities'},f,indent=2,allow_nan=False)
print(json.dumps({'windows':len(rows),'S':len(schema['S']),'Z':len(schema['Z']),'pebs_valid':sum(r['S'][-1]==1 for r in rows)}))
