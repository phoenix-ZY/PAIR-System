from pathlib import Path
import os,json,subprocess,hashlib,math
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"collection"))
from runtime import choose,save
P=Path(os.environ['PAIR_RUN_DIR']).resolve()
schedule=[]
def add(group,name,iters=66667,size=0,ops=120):schedule.append({'group':group,'name':name,'iterations':iters,'bytes':size,'ops':ops})
protocol=json.loads((P/'hardware/core/probe_protocol.json').read_text())
for p in protocol:
 if p['name']=='add_1':continue
 ops=p['operations_per_loop'];add('core',p['name'],max(64,8000000//ops),ops=ops)
for size in [16384,131072,1048576,8388608,67108864]:
 for k in [1,4,8]:add('memory',f'pointer_{k}',16384,size,128)
for n in ['add_1','add_8','divss_1','divss_8','mix_add_div_1of2','mix_add_div_3of4']:add('memory',n,55556,0,192 if n.startswith('mix') else 144)
for n in ['branch_alternate','branch_random50','branch_period4','branch_history16']:add('memory',n,4194304,32768,1)
for n in ['addsd','subsd','mulsd','divsd','addpd','mulpd']:
 for k in [1,4,8]:add('fp',f'{n}_{k}',55556,0,144)
if (P/'hardware/results.json').exists():raise FileExistsError('Use a new run directory')
out={'scope':'fixed-condition probe binaries; retain build and hash per host; no application labels','rows':[],'schedule':schedule,'sha256':{g:hashlib.sha256((P/'hardware'/g/'probe').read_bytes()).hexdigest() for g in ['core','memory','fp']}}
cpu,_,_,busy=choose();out['cpu']=cpu;out['busy_preflight']=busy
for i,s in enumerate(schedule):
 exe=P/'hardware'/s['group']/'probe';exe.chmod(0o755)
 cmd=[str(exe),s['name'],str(s['iterations']),str(s['bytes']),str(cpu)]
 r=subprocess.run(cmd,capture_output=True,text=True,timeout=20);row={'protocol':s,'argv':cmd,'rc':r.returncode,'stderr':r.stderr}
 if r.returncode==0:
  m=json.loads(r.stdout);row['measurement']=m
  checks={'full_pmu':m['time_enabled_ns']==m['time_running_ns'],'zero_faults':m['minor_faults_roi']==m['major_faults_roi']==0,'zero_switches':m['voluntary_switches_roi']==m['involuntary_switches_roi']==0}
  if s['name'].startswith('branch'):
   expected=7*s['iterations']+m['checksum']//3;checks['checksum']=m['checksum_ok']
  else:
   expected=(s['ops']*(2 if s['name'].startswith('forward64') else 1)+2)*s['iterations']
   if s['group']=='memory':checks['checksum']=m['checksum_ok']
   if s['group']=='fp':checks['checksum']=m['checksum']==0
  checks['instructions']=0<=m['instructions']-expected<2048
  row['checks']=checks;row['accepted']=all(checks.values())
 out['rows'].append(row);save(P/'hardware/progress.json',{'done':i+1,'total':len(schedule),'last':s['name'],'accepted':row.get('accepted',False)})
save(P/'hardware/results.json',out);print(json.dumps({'total':len(schedule),'accepted':sum(r.get('accepted',False) for r in out['rows'])}))
